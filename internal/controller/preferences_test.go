package controller

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/TykTechnologies/miso/internal/deployment"
	"github.com/TykTechnologies/miso/internal/guest"
	"github.com/TykTechnologies/miso/internal/policy"
	"go.yaml.in/yaml/v3"
)

const personal = `{"generation":"g1","preferences":{"idle_timeout":"2h"}}`

func TestPreferencesBoundToAssignment(t *testing.T) {
	s, m, c, conn, peer := fixture(t)
	c.power = "stopped"
	w := post(s, conn, "preferences", personal)
	if w.Code != 200 || c.stateCalls != 0 || c.starts != 0 {
		t.Fatal(w, c)
	}
	for _, data := range []string{
		current, `{"generation":"g1","preferences":null}`,
		strings.Replace(personal, "g1", "g2", 1),
		strings.Replace(personal, "2h", "1s", 1),
		strings.Replace(personal, "idle_timeout", "grace_period", 1),
		strings.Replace(personal, "idle_timeout", "max_hold_duration", 1),
		strings.Replace(personal, "idle_timeout", "owner", 1),
	} {
		if w := post(s, conn, "preferences", data); w.Code < 400 {
			t.Fatal("bad preferences accepted", data)
		}
	}
	if w := post(s, conn, "status", personal); w.Code != 400 {
		t.Fatal(w)
	}
	peer.UserProfile.LoginName = "different@" + deployment.Domain
	if w := post(s, conn, "preferences", personal); w.Code != 403 || c.stateCalls != 0 {
		t.Fatal(w)
	}
	for _, key := range []string{"slot", "generation", "owner", "user", "instance", "renewal"} {
		seat := m.Seat
		want := "30m"
		switch key {
		case "slot":
			seat.Slot = "p2"
		case "generation":
			seat.Generation = "g2"
		case "owner":
			seat.Owner = "other"
		case "user":
			seat.UserID++
		case "instance":
			seat.Instance = "i-00000000000000002"
		case "renewal":
			seat.DeviceSHA256 = strings.Repeat("a", 64)
			want = "2h"
		}
		other, om := restart(t, s, seat)
		r, err := other.act(t.Context(), om, "status", request{})
		if err != nil || r.Policy == nil || r.Policy.IdleTimeout != want || c.starts != 0 {
			t.Fatal(key, r.Policy, err)
		}
	}
	name := filepath.Join(s.dir, "preferences-"+m.preferenceKey()+".json")
	info, err := os.Stat(name)
	if err != nil || info.Mode().Perm() != 0600 {
		t.Fatal(info, err)
	}
	if err := os.WriteFile(name, []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.act(t.Context(), m, "check", request{}); !errors.Is(err, errPolicy) {
		t.Fatal("corrupt policy failed open", err)
	}
}

func TestPersonalScheduleWhileMacOffline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, m, c, conn, _ := fixture(t)
		// The synctest clock starts at midnight UTC. Disconnect after sync.
		const schedule = `{"generation":"g1","preferences":{"working_hours":{"days":["mon","tue","wed","thu","fri","sat","sun"],"timezone":"Etc/UTC","start":"00:00","end":"01:00","idle_timeout":"2h"},"outside_working_hours":{"idle_timeout":"15m"}}}`
		if w := post(s, conn, "preferences", schedule); w.Code != 200 {
			t.Fatal(w)
		}
		s, m = restart(t, s, m.Seat)
		sleeps := 0
		m.call = func(_ context.Context, path string, payload any) (guest.Status, error) {
			if path == "sleep" {
				if payload.(map[string]any)["manual"] != false {
					t.Fatal("unsafe manual override")
				}
				sleeps++
				return guest.Status{State: "draining", Reason: "committed"}, nil
			}
			win := payload.(guest.SleepWindow)
			if win.GraceSeconds != 300 || !win.ValidUntil.Equal(time.Now().Truncate(time.Minute).Add(time.Minute)) {
				t.Fatal(win)
			}
			st := guest.Status{State: "ready", Auto: true, Memory: 12, IdleSeconds: 3600, Reason: "idle", Nonce: "private"}
			if win.IdleSeconds == 900 {
				st.Reason = "eligible"
			} else if win.IdleSeconds != 7200 {
				t.Fatal(win)
			}
			return st, nil
		}
		for i := 0; i <= 65; i++ {
			r, err := s.act(t.Context(), m, "check", request{})
			want := "idle"
			if i >= 60 {
				want = "grace"
			}
			if i == 65 {
				want = "committed"
			}
			if err != nil || r.Guest.Reason != want || r.Guest.Nonce != "" {
				t.Fatal(i, r, err)
			}
			b, err := otlpBatch(m.Slot, m.Size, 250, r, nil, time.Now())
			if err != nil || !strings.Contains(string(b), "idle_timeout_seconds") || strings.Contains(string(b), "Etc/UTC") || strings.Contains(string(b), "working_hours") {
				t.Fatal(string(b), err)
			}
			time.Sleep(time.Minute)
		}
		if sleeps != 1 || c.starts != 0 {
			t.Fatal(sleeps, c)
		}
	})
}

func TestLiveLimitsAndInvalidReload(t *testing.T) {
	s, m, _, conn, _ := fixture(t)
	if err := s.UsePolicyFile("../../packaging/controller/hibernation.yaml"); err != nil {
		t.Fatal("packaged policy", err)
	}
	raw, err := yaml.Marshal(map[string]policy.Limits{"hibernation": policy.Defaults()})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "policy.yaml")
	put := func(data string) {
		if err := os.WriteFile(path, []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(string(raw))
	if err := s.UsePolicyFile(path); err != nil {
		t.Fatal(err)
	}
	if got, err := s.limits(); err != nil || got != policy.Defaults() {
		t.Fatal(got, err)
	}
	if w := post(s, conn, "preferences", personal); w.Code != 200 {
		t.Fatal(w)
	}
	tight := strings.ReplaceAll(string(raw), "4h", "1h")
	put(tight)
	if w := post(s, conn, "preferences", personal); w.Code != 200 || !strings.Contains(w.Body.String(), "global_max") {
		t.Fatal("unchanged preferences blocked open", w)
	}
	if w := post(s, conn, "preferences", strings.Replace(personal, "2h", "3h", 1)); w.Code != 422 {
		t.Fatal(w)
	}
	if w := post(s, conn, "hold", `{"generation":"g1","seconds":3601}`); w.Code != 422 {
		t.Fatal(w)
	}
	var r result
	if w := post(s, conn, "status", current); w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Policy == nil || r.Policy.IdleTimeout != "1h" || r.Policy.Source != "global_max" {
		t.Fatal(w)
	}
	if w := post(s, conn, "hold", `{"generation":"g1","seconds":3600}`); w.Code != 200 {
		t.Fatal(w)
	}
	// A live reload in the middle of a check must invalidate the old decision.
	m.transition.until = time.Time{}
	m.call = func(_ context.Context, path string, v any) (guest.Status, error) {
		if path != "status" {
			t.Fatal(path)
		}
		put(string(raw))
		return guest.Status{State: "ready", Reason: "eligible", Auto: true, Memory: 5, Nonce: "abc"}, nil
	}
	if r, err := s.act(t.Context(), m, "check", request{}); !errors.Is(err, errPolicy) || r.Guest.Nonce != "" {
		t.Fatal(r, err)
	}
	for _, broken := range []string{"", tight + "    bypass: true\n", tight + "---\n" + tight, strings.Replace(tight, "grace_period: 5m", "grace_period: 0s", 1)} {
		put(broken)
		if w := post(s, conn, "preferences", personal); w.Code != 424 {
			t.Fatal("accepted invalid global", w)
		}
		if _, err := s.act(t.Context(), m, "check", request{}); !errors.Is(err, errPolicy) {
			t.Fatal(err)
		}
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := s.act(t.Context(), m, "check", request{}); !errors.Is(err, errPolicy) {
		t.Fatal(err)
	}
}
