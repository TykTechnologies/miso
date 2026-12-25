// Package guest owns the workstation's final admission and hibernation decision.
// A controller can suggest sleep but cannot stop EC2 directly. Every admission
// and the final activity sample use the same lock.
package guest

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
)

type Config struct {
	NetworkCIDR  string `json:"network_cidr"`
	Generation   string `json:"generation"`
	InstanceID   string `json:"instance_id"`
	Region       string `json:"region"`
	ListenIP     string `json:"listen_ip"`
	ControllerIP string `json:"controller_ip"`
	Auto         bool   `json:"auto"`
	IdleSeconds  int    `json:"idle_seconds"`
	GraceSeconds int    `json:"grace_seconds"`
}

// SleepWindow carries only the timers for one controller decision. The guest
// retains its own activity, admission and resource checks.
type SleepWindow struct {
	IdleSeconds  int       `json:"idle_seconds"`
	GraceSeconds int       `json:"grace_seconds"`
	ValidUntil   time.Time `json:"valid_until,omitzero"`
}

func (w SleepWindow) expired(now time.Time) bool {
	return !w.ValidUntil.IsZero() && !now.Before(w.ValidUntil)
}

type Status struct {
	Generation  string  `json:"generation"`
	State       string  `json:"state"`
	Jobs        int     `json:"jobs"`
	Sessions    int     `json:"sessions"`
	Reason      string  `json:"reason"`
	IdleSeconds int     `json:"idle_seconds"`
	Auto        bool    `json:"auto"`
	Nonce       string  `json:"nonce,omitempty"`
	Resume      string  `json:"resume"`
	CPU         float64 `json:"cpu_percent"`
	Memory      float64 `json:"memory_percent"`
	Disk        float64 `json:"disk_percent"`
}

// Conserve roughly half of RAM as headroom for the Linux hibernation
// snapshot. MemAvailable is an estimate, not a guarantee. The pilot saw
// the kernel fail to allocate its image under heavy anonymous memory load.
// Keep this rule on sleep only. Existing jobs and new logins remain usable.
func (s *Status) CheckHeadroom() {
	if s.State != "ready" {
		return
	}
	switch s.Reason {
	case "idle", "grace", "eligible", "wake_grace":
		if s.Memory > 0 && s.Memory < 50 {
			return
		}
		s.Reason = "memory_pressure"
		if !(s.Memory > 0 && s.Memory <= 100) {
			s.Reason = "memory_unknown"
		}
		s.Nonce = ""
		s.IdleSeconds = 0
	}
}

type Snapshot struct {
	Sessions          int
	CPU, Memory, Disk float64
	// Block is a low-cardinality reason to defer sleep. Unhealthy also
	// prevents new admissions, e.g. an unmounted data volume.
	Block     string
	Unhealthy bool
}

type record struct {
	InstanceID, Generation, BootID, Epoch string
	Draining                              bool
	Disarmed, Resume                      string
	HoldUntil                             time.Time
}

type challenge struct {
	nonce, epoch string
	revision     uint64
	expiry       time.Time
	window       SleepWindow
}

type Gate struct {
	mu                                                 sync.Mutex
	cfg                                                Config
	rec                                                record
	persist                                            func(record) error
	observe                                            func() Snapshot
	now                                                func() time.Time
	lastActive, lastObserved, wakeUntil, drainingSince time.Time
	device                                             string
	attachUntil                                        time.Time
	revision                                           uint64
	ticket                                             challenge
	inflight                                           int
	sleepPrepared                                      bool
	uncertain                                          bool
}

const (
	wakeGrace      = 5 * time.Minute
	monitorGap     = 25 * time.Second
	ticketLifetime = 20 * time.Second
)

var (
	ErrBusy    = errors.New("unsafe transition")
	ErrStorage = errors.New("state storage unavailable")
)

func token() string {
	var b [24]byte
	rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// newGate requires a durable record or an explicitly fresh initialization.
// Never re-open admission after an uncertain submit on the same boot.
func newGate(cfg Config, bootID string, prior *record, persist func(record) error, observe func() Snapshot, now func() time.Time) (*Gate, error) {
	r := record{Generation: cfg.Generation, InstanceID: cfg.InstanceID, BootID: bootID, Epoch: token(), Resume: "initial"}
	if prior != nil {
		if prior.InstanceID != cfg.InstanceID || prior.Generation != cfg.Generation || prior.Epoch == "" || prior.BootID == "" {
			return nil, errors.New("guest state and host identity mismatch")
		}
		r = *prior
		if bootID != r.BootID {
			r.BootID, r.Epoch, r.Resume = bootID, token(), "cold"
			if r.Draining {
				r.Disarmed = "cold_fallback"
			}
			r.Draining = false
		} else if r.Draining {
			r.Disarmed = "uncertain_stop"
		}
	}
	if err := persist(r); err != nil {
		return nil, err
	}
	t := now()
	return &Gate{cfg: cfg, rec: r, persist: persist, observe: observe, now: now, lastActive: t,
		lastObserved: t, wakeUntil: t.Add(wakeGrace), drainingSince: t}, nil
}

func (g *Gate) saveLocked() error {
	if err := g.persist(g.rec); err != nil {
		g.uncertain = true
		g.ticket = challenge{}
		return fmt.Errorf("%w: %v", ErrStorage, err)
	}
	return nil
}

func (g *Gate) activity(t time.Time) {
	g.lastActive = t
	g.revision++
	g.ticket = challenge{}
}

func (g *Gate) sample() Status {
	return g.sampleWith(false, SleepWindow{})
}

func (g *Gate) sampleWith(issue bool, w SleepWindow) Status {
	t := g.now()
	s := Status{Generation: g.cfg.Generation, Jobs: g.inflight, Auto: g.cfg.Auto && g.rec.Disarmed == "" && !g.uncertain, Resume: g.rec.Resume}
	if g.uncertain {
		s.State, s.Reason = "checking", "state_unavailable"
		return s
	}
	if g.rec.Draining {
		s.State, s.Reason = "draining", "committed"
		if g.rec.Disarmed != "" {
			s.Reason = g.rec.Disarmed
		}
		if t.Sub(g.drainingSince) > 10*time.Minute {
			s.Reason = "uncertain_stop"
			s.Auto = false
		}
		return s
	}
	o := g.observe()
	now := g.now()
	if t.Sub(g.lastObserved) > monitorGap || now.Sub(t) > monitorGap {
		g.activity(now)
	}
	g.lastObserved = now
	s.CPU, s.Memory, s.Disk, s.Sessions = o.CPU, o.Memory, o.Disk, o.Sessions
	s.State = "ready"
	switch {
	case o.Unhealthy:
		s.State, s.Reason = "checking", o.Block
	case g.inflight > 0:
		s.Reason = "job"
	case o.Sessions > 0:
		s.Reason = "ssh"
	case o.Block != "":
		s.Reason = o.Block
	case now.Before(g.rec.HoldUntil):
		s.Reason = "hold"
	case now.Before(g.attachUntil):
		s.Reason = "attach"
	}
	if s.Reason != "" || s.State != "ready" {
		g.activity(now)
		return s
	}
	if w.IdleSeconds == 0 {
		w = SleepWindow{IdleSeconds: g.cfg.IdleSeconds, GraceSeconds: g.cfg.GraceSeconds}
	}
	s.IdleSeconds = int(now.Sub(g.lastActive) / time.Second)
	switch {
	case g.rec.Disarmed != "":
		s.Reason = g.rec.Disarmed
	case now.Before(g.wakeUntil):
		s.Reason = "wake_grace"
	case s.IdleSeconds < w.IdleSeconds:
		s.Reason = "idle"
	case s.IdleSeconds < w.IdleSeconds+w.GraceSeconds:
		s.Reason = "grace"
	default:
		s.Reason = "eligible"
	}
	s.CheckHeadroom()
	if s.Reason == "memory_pressure" || s.Reason == "memory_unknown" {
		g.activity(now)
		return s
	}
	// A nonce never substitutes for a new scan or the minimum wake guard.
	if issue && s.Auto && !now.Before(g.wakeUntil) {
		// A previous status poll may have used almost the entire lifetime.
		// Only the newest check can commit. Background ticks never issue.
		if w.expired(now) {
			g.ticket = challenge{}
			return s
		}
		g.ticket = challenge{nonce: token(), epoch: g.rec.Epoch, revision: g.revision, expiry: now.Add(ticketLifetime), window: w}
		s.Nonce = g.ticket.nonce
	}
	return s
}

func (g *Gate) Status() Status {
	return g.statusWith(SleepWindow{})
}

func (g *Gate) statusWith(w SleepWindow) Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sampleWith(true, w)
}

func (g *Gate) Tick() Status {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.sample()
}

func (g *Gate) Attach(ip string, seconds int) (Status, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sample()
	if s.State != "ready" || ip != g.cfg.ControllerIP || seconds <= 0 || seconds > 300 {
		return s, ErrBusy
	}
	t := g.now()
	g.activity(t)
	if until := t.Add(time.Duration(seconds) * time.Second); until.After(g.attachUntil) {
		g.device, g.attachUntil = ip, until
	}
	s.Reason, s.IdleSeconds = "attach", 0
	return s, nil
}

func (g *Gate) Hold(seconds int) (Status, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	s := g.sample()
	if s.State != "ready" || seconds <= 0 || seconds > 14400 {
		return s, ErrBusy
	}
	t := g.now()
	g.activity(t)
	if until := t.Add(time.Duration(seconds) * time.Second); until.After(g.rec.HoldUntil) {
		g.rec.HoldUntil = until
		if err := g.saveLocked(); err != nil {
			return Status{}, err
		}
	}
	s.Reason, s.IdleSeconds = "hold", 0
	return s, nil
}

// AdmitSSH is invoked in PAM account management, before a channel is admitted.
// TCP monitoring covers the rest of the transport (including multiplexed and
// forwarding-only sessions). Repeating admissions within the window supports IDEs.
func (g *Gate) AdmitSSH(remote string) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.rec.Draining || g.uncertain || remote == "" || remote != g.device || !g.now().Before(g.attachUntil) {
		return ErrBusy
	}
	if s := g.sample(); s.State != "ready" || !g.now().Before(g.attachUntil) {
		return ErrBusy
	}
	g.activity(g.now())
	return nil
}

// BeginJob returns a release function. No job command or output enters the daemon.
func (g *Gate) BeginJob() (func(), error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if s := g.sample(); s.State != "ready" {
		return nil, ErrBusy
	}
	g.inflight++
	g.activity(g.now())
	return sync.OnceFunc(func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.inflight--
		g.activity(g.now())
	}), nil
}

func (g *Gate) Commit(nonce string, manual bool) (Status, string, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	// Re-evaluate the same thresholds under the admission lock. A scan
	// can invalidate the ticket, so read it again after sampling.
	s := g.sampleWith(false, g.ticket.window)
	c := g.ticket
	t := g.now()
	if !s.Auto || s.State != "ready" || c.nonce == "" || c.nonce != nonce || c.epoch != g.rec.Epoch ||
		c.revision != g.revision || !t.Before(c.expiry) || c.window.expired(t) || t.Before(g.wakeUntil) ||
		(s.Reason != "eligible" && !(manual && (s.Reason == "idle" || s.Reason == "grace"))) {
		return s, "", ErrBusy
	}
	g.ticket = challenge{}
	g.rec.Draining = true
	g.sleepPrepared = false
	g.drainingSince = t
	if err := g.saveLocked(); err != nil {
		return Status{}, "", err
	}
	s.State, s.Reason = "draining", "committed"
	return s, g.rec.Epoch, nil
}

type outcome int

const (
	accepted outcome = iota
	rejected
	ambiguous
)

// The cloud CLI might itself return after thaw. Results from a different
// sleep attempt or epoch cannot alter the recovered state.
func (g *Gate) Outcome(epoch string, result outcome) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.rec.Draining || epoch != g.rec.Epoch || result == accepted {
		return nil
	}
	g.rec.Disarmed = "uncertain_stop"
	if result == rejected {
		g.rec.Disarmed = "stop_rejected"
		g.sleepPrepared = false
		g.rec.Draining = false
		g.activity(g.now())
	}
	return g.saveLocked()
}

func (g *Gate) Prepare() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.rec.Draining || g.uncertain {
		return ErrBusy
	}
	g.sleepPrepared = true
	return nil
}

// Resume requires an in-memory pre-hook canary, kernel suspend-time evidence
// and a matching boot ID. Uncertain or failed hibernations stay fenced.
func (g *Gate) Resume(bootID string, slept bool) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.rec.Draining || !g.sleepPrepared || bootID != g.rec.BootID || !slept || g.uncertain {
		g.sleepPrepared = false
		if g.rec.Draining {
			g.rec.Disarmed = "uncertain_stop"
			if err := g.saveLocked(); err != nil {
				return err
			}
		}
		return ErrBusy
	}
	g.rec.Epoch = token()
	g.rec.Draining = false
	g.rec.Resume = "warm"
	g.sleepPrepared = false
	g.attachUntil = time.Time{}
	g.device = ""
	t := g.now()
	g.wakeUntil = t.Add(wakeGrace)
	g.activity(t)
	return g.saveLocked()
}
