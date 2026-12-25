package guest

import (
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TykTechnologies/miso/internal/deployment"
)

type sim struct {
	*Gate
	nowAt     time.Time
	obs       Snapshot
	persisted record
	diskErr   bool
}

const configJSON = `{"generation":"g3","instance_id":"i-00000000000000001","listen_ip":"` + deployment.PrimaryNetwork + `.42","controller_ip":"` + deployment.PrimaryNetwork + `.85","region":"us-east-2","auto":true}`
const mac = deployment.PrimaryNetwork + ".85"

func simulated(t *testing.T) *sim {
	t.Helper()
	c, err := parseConfig([]byte(configJSON))
	if err != nil {
		t.Fatal(err)
	}
	x := &sim{nowAt: time.Now(), obs: Snapshot{Memory: 10}}
	x.Gate, err = newGate(c, "boot1", nil, func(r record) error {
		if x.diskErr {
			return errors.New("disk full")
		}
		x.persisted = r
		return nil
	}, func() Snapshot { return x.obs }, func() time.Time { return x.nowAt })
	if err != nil {
		t.Fatal(err)
	}
	return x
}

func (s *sim) idle(d time.Duration) {
	for d > 0 {
		step := min(d, 10*time.Second)
		s.nowAt = s.nowAt.Add(step)
		d -= step
		s.Tick()
	}
}

func (s *sim) eligible(t *testing.T) string {
	t.Helper()
	s.idle(35 * time.Minute)
	status := s.Status()
	if status.Reason != "eligible" || status.Nonce == "" {
		t.Fatalf("not ready: %+v", status)
	}
	return status.Nonce
}

func (s *sim) drain(t *testing.T) string {
	t.Helper()
	n := s.eligible(t)
	status, e, err := s.Commit(n, false)
	if err != nil || status.State != "draining" || e == "" || !s.persisted.Draining {
		t.Fatalf("not durably fenced: %+v %v", status, err)
	}
	return e
}

func TestUnknownAndExplicitVetoes(t *testing.T) {
	for _, test := range []struct {
		reason string
		obs    Snapshot
	}{
		{"ssh", Snapshot{Sessions: 1}}, {"docker_unknown", Snapshot{Block: "docker_unknown"}},
		{"user_process", Snapshot{Block: "user_process"}}, {"data_unavailable", Snapshot{Block: "data_unavailable", Unhealthy: true}},
		{"container", Snapshot{Block: "container"}}, {"memory_unknown", Snapshot{Block: "memory_unknown"}},
		{"cpu_busy", Snapshot{Block: "cpu_busy"}}, {"swap_low", Snapshot{Block: "swap_low"}},
	} {
		t.Run(test.reason, func(t *testing.T) {
			x := simulated(t)
			n := x.eligible(t)
			x.obs = test.obs
			if st, _, err := x.Commit(n, true); err == nil || st.Reason != test.reason || st.Nonce != "" {
				t.Fatalf("unsafe manual sleep: %+v", st)
			}
			if x.obs.Unhealthy {
				if _, err := x.Attach(mac, 10); err == nil {
					t.Fatal("unhealthy accepted")
				}
			}
			x.obs = Snapshot{Memory: 10}
			if _, _, err := x.Commit(n, true); err == nil {
				t.Fatal("replayed nonce")
			}
			if x.Status().IdleSeconds != 0 {
				t.Fatal("didn't reset idle time")
			}
		})
	}
}

func TestTimers(t *testing.T) {
	x := simulated(t)
	if s := x.Status(); s.Nonce != "" || s.Reason != "wake_grace" {
		t.Fatal(s)
	}
	x.idle(5 * time.Minute)
	s := x.Status()
	if s.Reason != "idle" || s.Nonce == "" {
		t.Fatal(s)
	}
	if _, _, err := x.Commit(s.Nonce, false); err == nil {
		t.Fatal("premature sleep")
	}
	x.idle(25 * time.Minute)
	if s := x.Status(); s.Reason != "grace" {
		t.Fatal(s)
	}
	x.idle(5 * time.Minute)
	old := x.Status()
	if old.Reason != "eligible" {
		t.Fatal(old)
	}
	x.idle(ticketLifetime)
	if _, _, err := x.Commit(old.Nonce, false); err == nil {
		t.Fatal("expired ticket")
	}
	n := x.Status().Nonce
	x.nowAt = x.nowAt.Add(30 * time.Minute)
	if _, _, err := x.Commit(n, false); err == nil {
		t.Fatal("unobserved interval")
	}
	if s := x.Status(); s.IdleSeconds != 0 {
		t.Fatal(s)
	}
	if _, _, err := x.Commit(x.Status().Nonce, true); err != nil {
		t.Fatal(err)
	}
}

func TestSSHAdmission(t *testing.T) {
	x := simulated(t)
	if x.AdmitSSH(mac) == nil {
		t.Fatal("unsolicited SSH")
	}
	for _, invalid := range []string{deployment.PrimaryNetwork + ".88", x.cfg.ListenIP, "::1", "127.0.0.1", "10.0.0.1", ""} {
		if _, err := x.Attach(invalid, 120); err == nil {
			t.Fatal(invalid)
		}
	}
	n := x.eligible(t)
	if _, err := x.Attach(mac, 180); err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.Commit(n, true); err == nil {
		t.Fatal("delayed stop")
	}
	if x.AdmitSSH("100.99.1.4") == nil {
		t.Fatal("wrong device")
	}
	for i := 0; i < 4; i++ {
		if err := x.AdmitSSH(mac); err != nil {
			t.Fatal(err)
		}
	}
	x.obs.Sessions = 1
	x.idle(40 * time.Minute)
	if x.Status().Reason != "ssh" || x.AdmitSSH(mac) == nil {
		t.Fatal("transport or expired reservation")
	}
	x.obs.Sessions = 0
	x.drain(t)
	if _, err := x.Attach(mac, 180); err == nil {
		t.Fatal("drain admitted attach")
	}
	if x.AdmitSSH(mac) == nil {
		t.Fatal("drain admitted SSH")
	}
}

func TestConcurrentJobsAndHolds(t *testing.T) {
	x := simulated(t)
	n := x.eligible(t)
	done1, err := x.BeginJob()
	if err != nil {
		t.Fatal(err)
	}
	done2, err := x.BeginJob()
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := x.Commit(n, true); err == nil {
		t.Fatal("slept through job")
	}
	done1()
	done1()
	x.idle(time.Hour)
	if s := x.Status(); s.Jobs != 1 || s.Reason != "job" || s.Nonce != "" {
		t.Fatal(s)
	}
	done2()
	if _, err := x.Hold(14401); err == nil {
		t.Fatal("unbounded hold")
	}
	if _, err := x.Hold(2400); err != nil {
		t.Fatal(err)
	}
	if _, err := x.Hold(10); err != nil {
		t.Fatal(err)
	}
	x.idle(36 * time.Minute)
	if x.Status().Reason != "hold" {
		t.Fatal("hold unexpectedly shortened")
	}
	x.idle(4 * time.Minute)
	if x.Status().Reason != "idle" {
		t.Fatal("hold never expired")
	}
	x.drain(t)
	if _, err := x.BeginJob(); err == nil {
		t.Fatal("admission while draining")
	}
}

func TestSimultaneousSleepAndAdmission(t *testing.T) {
	for i := 0; i < 100; i++ {
		x := simulated(t)
		n := x.eligible(t)
		var sleeps, admits atomic.Int32
		var wg sync.WaitGroup
		start := make(chan struct{})
		for j := 0; j < 16; j++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				<-start
				switch j % 4 {
				case 0:
					if _, err := x.BeginJob(); err == nil {
						admits.Add(1)
					}
				case 1:
					if _, err := x.Attach(mac, 60); err == nil {
						admits.Add(1)
					}
				case 2:
					if _, err := x.Hold(300); err == nil {
						admits.Add(1)
					}
				default:
					if _, _, err := x.Commit(n, false); err == nil {
						sleeps.Add(1)
					}
				}
			}()
		}
		close(start)
		wg.Wait()
		if sleeps.Load() > 1 || (sleeps.Load() == 1) == (admits.Load() > 0) {
			t.Fatal("nonexclusive transition")
		}
	}
}

func TestSuspendFallbackAndReplay(t *testing.T) {
	x := simulated(t)
	n := x.eligible(t)
	_, epoch, err := x.Commit(n, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = x.Prepare(); err != nil {
		t.Fatal(err)
	}
	if err = x.Resume("boot1", true); err != nil {
		t.Fatal(err)
	}
	if err = x.Outcome(epoch, ambiguous); err != nil {
		t.Fatal(err)
	}
	if s := x.Status(); s.Resume != "warm" || s.Reason != "wake_grace" || !s.Auto || s.Nonce != "" {
		t.Fatal(s)
	}
	x.eligible(t)
	if _, _, err = x.Commit(n, true); err == nil {
		t.Fatal("replayed old epoch")
	}
	x.drain(t)
	// Cold stop fallback on the next boot. Allow login but disarm.
	cold, err := newGate(x.cfg, "boot2", &x.persisted, x.persist, x.observe, x.now)
	if err != nil {
		t.Fatal(err)
	}
	if s := cold.Status(); s.State != "ready" || s.Resume != "cold" || s.Auto || s.Reason != "cold_fallback" {
		t.Fatal(s)
	}
}

func TestHealthRecovery(t *testing.T) {
	x := simulated(t)
	epoch := x.drain(t)
	if err := x.Outcome(epoch, rejected); err != nil {
		t.Fatal(err)
	}
	if s := x.Status(); s.State != "ready" || s.Auto || s.Reason != "stop_rejected" {
		t.Fatal(s)
	}
	y := simulated(t)
	epoch = y.drain(t)
	if err := y.Outcome(epoch, ambiguous); err != nil {
		t.Fatal(err)
	}
	if s := y.Status(); s.State != "draining" || s.Auto || s.Reason != "uncertain_stop" {
		t.Fatal(s)
	}
	if y.Resume("boot1", true) == nil {
		t.Fatal("resume without pre-hook")
	}
	if err := y.Prepare(); err != nil {
		t.Fatal(err)
	}
	if y.Resume("boot1", false) == nil {
		t.Fatal("no kernel suspend evidence")
	}
	if y.Resume("boot2", true) == nil {
		t.Fatal("wrong boot")
	}
	y.Gate, _ = newGate(y.cfg, "boot1", &y.persisted, y.persist, y.observe, y.now)
	if y.Status().State != "draining" {
		t.Fatal("cleared fence on crash")
	}
}

func TestFailClosed(t *testing.T) {
	x := simulated(t)
	x.cfg.Auto = false
	x.idle(time.Hour)
	if x.Status().Nonce != "" {
		t.Fatal("shadow armed")
	}
	x.cfg.Auto = true
	n := x.eligible(t)
	x.diskErr = true
	if _, _, err := x.Commit(n, false); !errors.Is(err, ErrStorage) {
		t.Fatal(err)
	}
	if x.Status().State != "checking" {
		t.Fatal("storage failure")
	}
	x.diskErr = false
	x.cfg.Generation = "new"
	if _, err := newGate(x.cfg, "boot2", &x.persisted, x.persist, x.observe, x.now); err == nil {
		t.Fatal("wrong generation")
	}
}

func TestStateAndConfig(t *testing.T) {
	for _, v := range []string{"{}", configJSON + "{}", "{", `{"unknown":2}`} {
		if _, err := parseConfig([]byte(v)); err == nil {
			t.Fatal(v)
		}
	}
	x := simulated(t)
	x.drain(t)
	path := filepath.Join(t.TempDir(), "state.json")
	if r, err := readState(path); r != nil || err != nil {
		t.Fatal(r, err)
	}
	if err := saveState(path, x.rec); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	stored, err := readState(path)
	if err != nil || *stored != x.rec {
		t.Fatal(stored, err)
	}
	if err = os.WriteFile(path, []byte("broken"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = readState(path); err == nil {
		t.Fatal("invalid state accepted")
	}
}

func TestReservationRenewalAndFailedHook(t *testing.T) {
	x := simulated(t)
	if _, err := x.Attach(mac, 90); err != nil {
		t.Fatal(err)
	}
	x.idle(10 * time.Second)
	if _, err := x.Attach(mac, 1); err != nil {
		t.Fatal(err)
	}
	x.idle(20 * time.Second)
	if err := x.AdmitSSH(mac); err != nil {
		t.Fatal("shorter attach truncated lease")
	}
	x.idle(61 * time.Second)
	if x.AdmitSSH(mac) == nil {
		t.Fatal("expired lease")
	}
	epoch := x.drain(t)
	if err := x.Prepare(); err != nil {
		t.Fatal(err)
	}
	if err := x.Outcome(epoch, rejected); err != nil {
		t.Fatal(err)
	}
	if x.sleepPrepared || x.Resume("boot1", true) == nil {
		t.Fatal("stale hook")
	}
	y := simulated(t)
	y.drain(t)
	if err := y.Prepare(); err != nil {
		t.Fatal(err)
	}
	if y.Resume("boot1", false) == nil || y.Resume("boot1", true) == nil {
		t.Fatal("replayed post")
	}
}

func TestMemoryRiseBeforeCommit(t *testing.T) {
	for _, manual := range []bool{true, false} {
		g := simulated(t)
		g.obs.Memory = 49
		nonce := g.eligible(t)
		g.obs.Memory = 50
		st, _, err := g.Commit(nonce, manual)
		if !errors.Is(err, ErrBusy) || st.Reason != "memory_pressure" || st.Nonce != "" || g.persisted.Draining {
			t.Fatalf("memory guard failed: %+v %v", st, err)
		}
		g.obs.Memory = 49
		if st, _, err := g.Commit(nonce, true); !errors.Is(err, ErrBusy) || st.IdleSeconds != 0 || st.Reason != "idle" {
			t.Fatalf("stale manual sleep or idle time after pressure: %+v %v", st, err)
		}
		g.obs.Memory = 80
		g.idle(time.Minute)
		if st, err := g.Attach(mac, 60); err != nil || st.State != "ready" {
			t.Fatal("must admit work under memory pressure", st, err)
		}
		g.obs.Memory = 35
		g.idle(2 * time.Minute)
		if st := g.Status(); st.Reason != "idle" {
			t.Fatalf("old countdown reused: %+v", st)
		}
		g.eligible(t)
	}
}

func TestPressureDuringWakeGrace(t *testing.T) {
	g := simulated(t)
	g.obs.Memory = 55
	g.idle(4 * time.Minute)
	g.obs.Memory = 25
	g.idle(time.Minute)
	if st := g.Status(); st.IdleSeconds != 60 || st.Reason != "idle" {
		t.Fatal(st)
	}
}

func TestPollingDoesNotShortenSleepChallenge(t *testing.T) {
	x := simulated(t)
	previous := x.eligible(t)
	x.idle(ticketLifetime - 10*time.Millisecond)
	current := x.Status()
	if _, _, err := x.Commit(previous, false); !errors.Is(err, ErrBusy) {
		t.Fatal("superseded challenge accepted before its original expiry")
	}
	x.idle(20 * time.Millisecond)
	if st, _, err := x.Commit(current.Nonce, false); err != nil {
		t.Fatalf("status poll interfered with a fresh controller check: %+v %v", st, err)
	}
}

func TestIdleWindowBoundToChallenge(t *testing.T) {
	x := simulated(t)
	short := SleepWindow{IdleSeconds: 900, GraceSeconds: 60}
	x.idle(15 * time.Minute)
	if s := x.statusWith(short); s.Reason != "grace" {
		t.Fatal(s)
	}
	x.idle(time.Minute)
	early := x.statusWith(short)
	if early.Reason != "eligible" || early.Nonce == "" {
		t.Fatal(early)
	}
	if s := x.Status(); s.Reason != "idle" || s.IdleSeconds != 960 {
		t.Fatalf("guest defaults or idle counter overwritten: %+v", s)
	}
	if _, _, err := x.Commit(early.Nonce, false); !errors.Is(err, ErrBusy) {
		t.Fatal("superseded policy accepted")
	}
	s := x.statusWith(short)
	x.Tick()
	if _, _, err := x.Commit(s.Nonce, false); err != nil {
		t.Fatal("automatic sleep failed at short threshold", err)
	}
}

func TestIdleWindowRechecksOnCommit(t *testing.T) {
	for _, reason := range []string{"deadline", "job", "ssh", "pressure"} {
		t.Run(reason, func(t *testing.T) {
			x := simulated(t)
			x.idle(16 * time.Minute)
			w := SleepWindow{IdleSeconds: 900, GraceSeconds: 60, ValidUntil: x.nowAt.Add(time.Second)}
			s := x.statusWith(w)
			if s.Reason != "eligible" || s.Nonce == "" {
				t.Fatal(s)
			}
			switch reason {
			case "deadline":
				x.nowAt = w.ValidUntil
			case "job":
				done, err := x.BeginJob()
				if err != nil {
					t.Fatal(err)
				}
				defer done()
			case "ssh":
				x.obs.Sessions = 1
			case "pressure":
				x.obs.Memory = 50
			}
			if _, _, err := x.Commit(s.Nonce, false); !errors.Is(err, ErrBusy) || x.persisted.Draining {
				t.Fatal("unexpected sleep", err)
			}
		})
	}
}
