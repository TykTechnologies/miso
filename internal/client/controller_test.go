//go:build integration

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TykTechnologies/miso/internal/controller"
	"github.com/TykTechnologies/miso/internal/policy"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// Keep the guest stopped in this fixture. No network calls beyond the
// loopback controller, even when an explicit user request reaches Start.
type offlineCloud struct {
	starts  atomic.Int32
	queries atomic.Int32
}

func (c *offlineCloud) State(context.Context, controller.Seat) (string, error) {
	c.queries.Add(1)
	return "stopped", nil
}
func (c *offlineCloud) Start(context.Context, controller.Seat) error { c.starts.Add(1); return nil }

func TestControllerWire(t *testing.T) {
	cfg := sampleConfig(t)
	server, ca := testCert(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	device, pub := testCert(t, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	cfg.ServerCA = ca
	cfg.ClientCert = pub
	seat := controller.Seat{Slot: cfg.Slot, Generation: cfg.Generation, Owner: "team-a", Instance: "i-00000000000000001", IP: "10.90.40.132", Size: "standard", Login: "test@example.org", Node: "node1", UserID: 3, DeviceSHA256: fmt.Sprintf("%x", sha256.Sum256(device.Certificate[0]))}
	// Same generation, two valid device certificates. Exercise authorization
	// even when a user supplies another enrolled device's certificate and key.
	second, _ := testCert(t, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	seatB := controller.Seat{Slot: "slot-b", Generation: cfg.Generation, Owner: "team-b", Instance: "i-00000000000000002",
		IP: "10.90.40.133", Size: "large", Login: "second@example.org", Node: "node2", UserID: 4, DeviceSHA256: fmt.Sprintf("%x", sha256.Sum256(second.Certificate[0]))}
	var asSecond atomic.Bool
	cloud := new(offlineCloud)
	var revoked atomic.Bool
	var handshakes atomic.Int32
	who := func(context.Context, string) (*apitype.WhoIsResponse, error) {
		active := seat
		if asSecond.Load() {
			active = seatB
		}
		uid := tailcfg.UserID(active.UserID)
		return &apitype.WhoIsResponse{Node: &tailcfg.Node{User: uid, Expired: revoked.Load(), KeyExpiry: time.Now().Add(time.Hour), StableID: tailcfg.StableNodeID(active.Node), Addresses: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}}, UserProfile: &tailcfg.UserProfile{ID: uid, LoginName: active.Login}}, nil
	}
	var rejected atomic.Int32
	start := func(t *testing.T, seats ...controller.Seat) Config {
		t.Helper()
		backend, err := controller.New(controller.Config{Tailnet: "test", ControllerIP: "10.90.40.36", Seats: seats}, cloud, who, server, nil, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(backend)
		srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, VerifyConnection: func(cs tls.ConnectionState) error {
			handshakes.Add(1)
			err := backend.VerifyDevice(cs)
			if err != nil {
				rejected.Add(1)
			}
			return err
		}, Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, NextProtos: []string{"http/1.1"}}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		local := cfg
		local.Address = srv.Listener.Addr().String()
		return local
	}
	conf, err := cfg.TLS(device.PrivateKey.(ed25519.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	t.Run("operator renewal", func(t *testing.T) {
		python := os.Getenv("MISO_TEST_RENEW_PYTHON")
		if python == "" {
			t.Skip("set MISO_TEST_RENEW_PYTHON to a Python interpreter with cryptography")
		}
		dir := t.TempDir()
		if err := os.Chmod(dir, 0700); err != nil {
			t.Fatal(err)
		}
		key := device.PrivateKey.(ed25519.PrivateKey)
		old := cfg
		old.ClientCert, err = deviceCertificate(key, time.Now().Add(-31*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		b, _ := pem.Decode([]byte(old.ClientCert))
		assigned := seat
		assigned.DeviceSHA256 = fmt.Sprintf("%x", sha256.Sum256(b.Bytes))
		inventory := controller.Config{Tailnet: "test", ControllerIP: "10.90.40.36", Seats: []controller.Seat{assigned, seatB}}
		path := filepath.Join(dir, "config.json")
		if err := saveRenewal(path, old); err != nil {
			t.Fatal(err)
		}
		input := filepath.Join(dir, "inventory")
		if err := saveRenewal(input, inventory); err != nil {
			t.Fatal(err)
		}
		// Only the test transport address is redirected. The TLS server name
		// and all three credentials use the ordinary client and controller.
		dest := start(t, inventory.Seats...).Address
		run := func() error {
			_, err := renew(t.Context(), dir, key, func(ctx context.Context, c Config, k ed25519.PrivateKey) error {
				c.Address = dest
				return verifyRenewal(ctx, c, k)
			})
			return err
		}
		if err := run(); err != nil {
			t.Fatal(err)
		}
		if err := run(); err == nil {
			t.Fatal("client moved before operator acceptance")
		}
		output := filepath.Join(dir, "candidate")
		cmd := exec.Command(python, "-B", "../../tools/enroll.py", "renew", output,
			"--assignment", input, "--public", filepath.Join(dir, "renewal.json"))
		if msg, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("operator review %v: %s", err, msg)
		}
		data, err := os.ReadFile(filepath.Join(output, "config_json"))
		var next controller.Config
		if err != nil || json.Unmarshal(data, &next) != nil || len(next.Seats) != 2 || next.Seats[1] != seatB {
			t.Fatal("invalid operator result", err)
		}
		dest = start(t, next.Seats...).Address
		if err := run(); err != nil {
			t.Fatal(err)
		}
		data, err = os.ReadFile(path)
		activated, parseErr := parseConfig(data)
		old.ClientCert = activated.ClientCert
		if err != nil || parseErr != nil || activated != old || cloud.starts.Load() != 0 {
			t.Fatal("unexpected enrollment change or wake")
		}
	})
	t.Run("same seat renewal", func(t *testing.T) {
		renewed, _ := testCert(t, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
		expired, _ := testCert(t, x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Minute))
		// Restart with only the enrolled fingerprint changed. Keep the same
		// identity, generation, SSH host pin and controller certificate.
		for _, phase := range []struct {
			name        string
			pin, denied tls.Certificate
			expired     bool
		}{
			{"before", device, renewed, false},
			{"after", renewed, device, false},
			{"expired but still pinned", expired, expired, true},
		} {
			t.Run(phase.name, func(t *testing.T) {
				current := seat
				current.DeviceSHA256 = fmt.Sprintf("%x", sha256.Sum256(phase.pin.Certificate[0]))
				local := start(t, current)
				// Present the leaf directly so client-side expiry checks cannot
				// mask a controller accepting an expired certificate.
				present := func(cert tls.Certificate) *Client {
					tlsCfg := conf.Clone()
					tlsCfg.Certificates = []tls.Certificate{cert}
					return New(local, tlsCfg)
				}
				if !phase.expired {
					got, err := present(phase.pin).Do(t.Context(), "status", Request{})
					if err != nil || got.Power != "stopped" {
						t.Fatal("current certificate rejected", got, err)
					}
				}
				before, denials := cloud.queries.Load(), rejected.Load()
				stale := present(phase.denied)
				for _, op := range []string{"status", "open"} {
					if _, err := stale.Do(t.Context(), op, Request{}); err != ErrUnauthorized {
						t.Fatal(op, err)
					}
				}
				// The SSH transport returns the raw TLS alert. Confirm all
				// three denials at the handshake before any cloud operation.
				if err := stale.Proxy(t.Context(), strings.NewReader(""), io.Discard); err == nil {
					t.Fatal("SSH relay accepted stale certificate")
				}
				if rejected.Load()-denials != 3 || cloud.queries.Load() != before || cloud.starts.Load() != 0 {
					t.Fatal("expected three device rejections and no cloud operations")
				}
			})
		}
	})
	cfg = start(t, seat, seatB)
	api := New(cfg, conf)
	t.Run("two assigned devices", func(t *testing.T) {
		other := conf.Clone()
		other.Certificates = []tls.Certificate{second}
		clientB := New(cfg, other)
		defer asSecond.Store(false)
		// A local file never identifies another seat. Only the paired
		// certificate and peer may change its policy, even while stopped.
		local, err := parsePreferences([]byte(scheduleYAML))
		if err != nil {
			t.Fatal(err)
		}
		beforeSync := cloud.queries.Load()
		var displayed strings.Builder
		if err := api.showPolicy(t.Context(), &displayed, local.Hibernation); err != nil || !strings.Contains(displayed.String(), "working_hours") || cloud.queries.Load() != beforeSync {
			t.Fatal("expected policy acknowledgement without a cloud call", displayed.String(), err)
		}
		for i, pair := range [][2]*Client{{api, clientB}, {clientB, api}} {
			asSecond.Store(i == 1)
			got, err := pair[0].Do(t.Context(), "status", Request{})
			if err != nil || got.Size != []string{seat.Size, seatB.Size}[i] {
				t.Fatal("wrong owner routing", got, err)
			}
			if got.Policy == nil || (i == 0 && !strings.Contains(got.Policy.Source, "working_hours")) || (i == 1 && got.Policy.Source != "global") {
				t.Fatal("unexpected policy for enrolled user", i, got.Policy)
			}
			before := cloud.queries.Load()
			for _, op := range []string{"status", "open", "sleep", "resize", "create", "hold", "preferences"} {
				var args Request
				if op == "preferences" {
					args.Preferences = &policy.Preferences{}
				}
				if op == "resize" {
					args.Size = "large"
				}
				if op == "hold" {
					args.Seconds = 900
				}
				if _, err := pair[1].Do(t.Context(), op, args); err != ErrUnauthorized {
					t.Fatal(op, err)
				}
			}
			if err := pair[1].Proxy(t.Context(), strings.NewReader(""), io.Discard); err != ErrUnauthorized {
				t.Fatal("SSH", err)
			}
			if cloud.queries.Load() != before || cloud.starts.Load() != 0 {
				t.Fatal("cross-user request reached the cloud")
			}
		}
		asSecond.Store(false)
		displayed.Reset()
		if err := api.showPolicy(t.Context(), &displayed, nil); err != nil || !strings.Contains(displayed.String(), "working_hours") {
			t.Fatal("lost personal schedule after denied request", err, displayed.String())
		}
		reset, err := api.Do(t.Context(), "preferences", Request{Preferences: &policy.Preferences{}})
		if err != nil || reset.Policy == nil || reset.Policy.Source != "global" || reset.Policy.IdleTimeout != "30m" || cloud.starts.Load() != 0 {
			t.Fatal("expected explicit reset without wake", err, reset.Policy)
		}
	})
	t.Run("unlisted device certificate", func(t *testing.T) {
		other, _ := testCert(t, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
		stale := conf.Clone()
		stale.Certificates = []tls.Certificate{other}
		ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
		defer cancel()
		before := handshakes.Load()
		_, err := New(cfg, stale).Open(ctx)
		if err != ErrUnauthorized || handshakes.Load()-before != 1 || cloud.starts.Load() != 0 {
			t.Fatalf("expected immediate device rejection, got %v after %d attempts", err, handshakes.Load()-before)
		}
	})
	for _, a := range []string{"status", "machine create", "machine resize --size large", "machine hibernate", "hold 30s"} {
		op, err := parse(strings.Fields(a))
		if err != nil {
			t.Fatal(err)
		}
		got, err := api.Do(t.Context(), op.action, op.input)
		var want error
		if op.action == "sleep" || op.action == "hold" {
			want = ErrBusy
		}
		if err != want || got.Power != "stopped" {
			t.Fatalf("action %s: response %+v error %v", a, got, err)
		}
	}
	// Read the operator request back across the TLS boundary and then withdraw it.
	pending, err := api.Do(t.Context(), "status", Request{})
	if err != nil || pending.RequestedSize != "large" || pending.RequestedAt.IsZero() || pending.Size != seat.Size || pending.Power != "stopped" {
		t.Fatalf("missing pending resize: %+v %v", pending, err)
	}
	if _, err = api.Do(t.Context(), "resize", Request{Size: seat.Size}); err != nil {
		t.Fatal(err)
	}
	cleared, err := api.Do(t.Context(), "status", Request{})
	if err != nil || cleared.RequestedSize != "" || !cleared.RequestedAt.IsZero() || cleared.Size != seat.Size {
		t.Fatalf("unexpected pending resize: %+v %v", cleared, err)
	}
	if err := api.Proxy(t.Context(), strings.NewReader(""), io.Discard); err != ErrBusy {
		t.Fatalf("proxy %v", err)
	}
	if cloud.starts.Load() != 0 {
		t.Fatal("implicit wake")
	}
	revoked.Store(true)
	if _, err := api.Open(t.Context()); err != ErrUnauthorized || cloud.starts.Load() != 0 {
		t.Fatal("revoked peer reached cloud", err)
	}
	revoked.Store(false)
	got, err := api.Do(t.Context(), "open", Request{})
	if err != nil || got.Power != "pending" || cloud.starts.Load() != 1 {
		t.Fatal(got, err)
	}
}
