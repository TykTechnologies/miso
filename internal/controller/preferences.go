package controller

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/TykTechnologies/miso/internal/guest"
	"github.com/TykTechnologies/miso/internal/policy"
	"go.yaml.in/yaml/v3"
)

var errPolicy = errors.New("invalid or unavailable hibernation policy")
var errLimit = errors.New("outside hibernation policy")

// Called once before Run. A missing or invalid operator file must never
// silently relax a limit. An atomic replacement applies without a restart.
func (s *Service) UsePolicyFile(path string) error {
	if path == "" {
		return errPolicy
	}
	s.policyPath = path
	_, err := s.limits()
	return err
}

func readPolicyFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0022 != 0 {
		return nil, errPolicy
	}
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(data) > 4096 {
		return nil, errPolicy
	}
	return data, nil
}

func (s *Service) limits() (policy.Limits, error) {
	if s.policyPath == "" {
		return policy.Defaults(), nil
	}
	var cfg struct {
		Hibernation policy.Limits `yaml:"hibernation"`
	}
	b, err := readPolicyFile(s.policyPath)
	if err != nil {
		return policy.Limits{}, errPolicy
	}
	d := yaml.NewDecoder(bytes.NewReader(b))
	d.KnownFields(true)
	if d.Decode(&cfg) != nil || d.Decode(new(any)) != io.EOF || cfg.Hibernation.Validate() != nil {
		return policy.Limits{}, errPolicy
	}
	return cfg.Hibernation, nil
}

// A new device certificate for the same assignment keeps preferences. A
// different user, replacement or generation starts with the fleet settings.
func (m *machine) preferenceKey() string {
	return fmt.Sprintf("%x", sha256.Sum256(fmt.Appendf(nil, "%s/%s/%d/%s/%s", m.Slot, m.Owner, m.UserID, m.Generation, m.Instance)))
}

type preferenceRecord struct {
	Key         string              `json:"assignment"`
	Preferences *policy.Preferences `json:"preferences"`
}

// The seat gate serializes writes, reads and the final sleep decision.
func (s *Service) preferences(m *machine, limits policy.Limits, update *policy.Preferences) (policy.Preferences, error) {
	key := m.preferenceKey()
	path := filepath.Join(s.dir, "preferences-"+key+".json")
	data, err := readPolicyFile(path)
	var record preferenceRecord
	if err == nil {
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		if d.Decode(&record) != nil || d.Decode(new(any)) != io.EOF || record.Key != key || record.Preferences == nil || record.Preferences.Validate() != nil {
			return policy.Preferences{}, errPolicy
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return policy.Preferences{}, errPolicy
	}
	if update == nil {
		if record.Preferences != nil {
			return *record.Preferences, nil
		}
		return policy.Preferences{}, nil
	}
	// An unchanged config on a Mac must not lock its owner out after
	// a fleet limit tightens. Resolve clamps the previously accepted value.
	change := preferenceRecord{key, update}
	b, _ := json.Marshal(change)
	same := bytes.Equal(bytes.TrimSpace(data), b)
	if !same && limits.Check(*update) != nil {
		return policy.Preferences{}, errLimit
	}
	dir, err := os.Open(s.dir)
	if err != nil {
		return policy.Preferences{}, err
	}
	defer dir.Close()
	if same {
		return *update, dir.Sync()
	}
	return *update, writeRecord(dir, path, change)
}

// Compute from current wall time on every sample, even without a Mac.
// Do not let crossing into a shorter timeout skip the grace interval.
type transition struct {
	idle, grace int
	until       time.Time
}

func (t *transition) observe(w guest.SleepWindow, now time.Time) {
	if t.idle != w.IdleSeconds || t.grace != w.GraceSeconds {
		t.idle, t.grace = w.IdleSeconds, w.GraceSeconds
		t.until = now.Add(time.Duration(t.grace) * time.Second)
	}
}

func (s *Service) resolve(m *machine, update *policy.Preferences, now time.Time) (*policy.Effective, guest.SleepWindow, error) {
	var window guest.SleepWindow
	limits, err := s.limits()
	if err != nil {
		return nil, window, err
	}
	p, err := s.preferences(m, limits, update)
	if err != nil {
		return nil, window, err
	}
	current := limits.Resolve(p, now)
	window.IdleSeconds, window.GraceSeconds = current.Seconds()
	if p.WorkingHours != nil {
		window.ValidUntil = now.UTC().Truncate(time.Minute).Add(time.Minute)
	}
	m.transition.observe(window, now)
	return &current, window, nil
}
