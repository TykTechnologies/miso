package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"log/slog"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/TykTechnologies/miso/internal/deployment"
	"github.com/TykTechnologies/miso/internal/guest"
)

func restart(t *testing.T, s *Service, seat Seat) (*Service, *machine) {
	t.Helper()
	cfg := Config{Tailnet: "T", ControllerIP: s.ip, Seats: []Seat{seat}}
	next, err := New(cfg, s.cloud, s.who, tls.Certificate{}, nil, s.dir)
	if err != nil {
		t.Fatal(err)
	}
	return next, next.fleet[seat.DeviceSHA256]
}

func TestRestartWhileAsleep(t *testing.T) {
	for _, resume := range []string{"warm", "cold"} {
		t.Run(resume, func(t *testing.T) {
			s, m, cloud, _, _ := fixture(t)
			m.call = func(_ context.Context, path string, _ any) (guest.Status, error) {
				if path == "sleep" {
					return guest.Status{State: "draining", Reason: "committed"}, nil
				}
				return guest.Status{State: "ready", Auto: true, Reason: "eligible", Memory: 10, Nonce: "once"}, nil
			}
			m.wakeStarted = time.Now()
			if _, err := s.act(t.Context(), m, "check", request{}); err != nil || !m.sleepRequested || !m.wakeStarted.IsZero() {
				t.Fatal("expected acknowledged sleep", err)
			}
			for _, key := range []string{"slot", "owner", "generation", "instance"} {
				other := m.Seat
				switch key {
				case "slot":
					other.Slot = "p2"
				case "owner":
					other.Owner = "owner2"
				case "generation":
					other.Generation = "g2"
				case "instance":
					other.Instance = "i-00000000000000002"
				}
				if _, otherMachine := restart(t, s, other); otherMachine.sleepRequested {
					t.Fatal("marker crossed", key)
				}
			}
			cloud.power = "stopped"
			s, m = restart(t, s, m.Seat)
			r, err := s.act(t.Context(), m, "check", request{})
			if err != nil || !r.sleepRequested || cloud.starts != 0 {
				t.Fatal("missing marker or implicit wake")
			}
			cloud.power = "running"
			m.call = func(_ context.Context, path string, _ any) (guest.Status, error) {
				if path != "status" {
					t.Fatalf("unexpected power operation %s", path)
				}
				return guest.Status{State: "ready", Reason: "wake_grace", Memory: 10, Auto: resume == "warm", Resume: resume}, nil
			}
			r, err = s.act(t.Context(), m, "check", request{})
			if err != nil {
				t.Fatal(err)
			}
			m.publish(t.Context(), r, time.Time{}) // startup check must leave events for the first tick
			got := map[string]float64{}
			for _, p := range m.measurements(r) {
				got[p.MetricName] += p.Value
			}
			if resume == "warm" && (got["HibernateSuccess"] != 1 || got["HibernateFailure"] != 0) ||
				resume == "cold" && (got["HibernateFailure"] != 1 || got["ColdFallback"] != 1 || got["HibernateSuccess"] != 0) {
				t.Fatal(got)
			}
			if _, again := restart(t, s, m.Seat); again.sleepRequested {
				t.Fatal("consumed marker replayed")
			}
		})
	}
}

func TestAbandonedWake(t *testing.T) {
	s, m, _, conn, _ := fixture(t)
	s.banner = func(context.Context, string) bool { return true }
	m.requested = time.Now().Add(-10 * time.Minute)
	m.wakeStarted = m.requested
	if post(s, conn, "open", current).Code != 200 || !m.requested.IsZero() || !m.wakeStarted.IsZero() || len(m.events) != 0 {
		t.Fatal("stale latency recorded")
	}
	m.requested = time.Now().Add(-time.Second)
	m.wakeStarted = m.requested
	if post(s, conn, "open", current).Code != 200 || len(m.events) != 2 {
		t.Fatal("missing valid latency")
	}
}

func TestStartupHealthBeforeMinuteBoundary(t *testing.T) {
	t.Setenv(deployment.OTLPEnv, "")
	var log bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(&log, nil)))
	defer slog.SetDefault(old)
	var start, tick string
	synctest.Test(t, func(t *testing.T) {
		s, _, cloud, _, _ := fixture(t)
		cloud.power = "pending" // No metric points or external requests.
		time.Sleep(43 * time.Second)
		start, tick = time.Now().Format(time.RFC3339), time.Now().Add(17*time.Second).Format(time.RFC3339)
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s.Run(ctx)
		time.Sleep(18 * time.Second)
	})
	// A startup at :43 must log immediately and again 17 seconds later.
	if strings.Count(log.String(), `"msg":"sample"`) != 2 || !strings.Contains(log.String(), start) || !strings.Contains(log.String(), tick) {
		t.Fatal(log.String())
	}
}
