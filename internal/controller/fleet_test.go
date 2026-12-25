package controller

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/TykTechnologies/miso/internal/deployment"
	"tailscale.com/tailcfg"
)

func secondAssignment() (Seat, *tls.ConnectionState) {
	c := &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{{Raw: []byte("two"), NotAfter: time.Now().Add(time.Hour)}}}
	return Seat{Slot: "p2", Generation: "g1", Owner: "owner2", Instance: "i-00000000000000002", IP: deployment.PrimaryNetwork + ".133", Size: "standard", Login: "second@" + deployment.Domain, Node: "node2", UserID: 4, DeviceSHA256: certificateID(c)}, c
}

func fleetPin(t *testing.T, seat Seat, change func(*x509.Certificate)) string {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dns := seat.Slot + "-" + seat.Generation + ".internal"
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: dns}, DNSNames: []string{dns},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), BasicConstraintsValid: true,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if change != nil {
		change(c)
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestDedicatedGuestPin(t *testing.T) {
	seat, _ := secondAssignment()
	pin := fleetPin(t, seat, nil)
	pool, err := guestRoots(seat, pin)
	if err != nil {
		t.Fatal(err)
	}
	for i, p := range []string{pin, fleetPin(t, seat, nil)} {
		block, _ := pem.Decode([]byte(p))
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: "p2-g1.internal"})
		if (err == nil) != (i == 0) {
			t.Fatal("guest must trust exactly its own leaf")
		}
	}
	block, _ := pem.Decode([]byte(pin))
	block.Bytes[len(block.Bytes)-1] ^= 1
	for key, p := range map[string]string{
		"signature": string(pem.EncodeToMemory(block)), "trailing": pin + "\n", "extra": pin + pin, "prefix": "\n" + pin,
		"ca":      fleetPin(t, seat, func(c *x509.Certificate) { c.IsCA = true }),
		"expired": fleetPin(t, seat, func(c *x509.Certificate) { c.NotAfter = time.Now() }),
		"future":  fleetPin(t, seat, func(c *x509.Certificate) { c.NotBefore = time.Now().Add(time.Minute) }),
		"alias":   fleetPin(t, seat, func(c *x509.Certificate) { c.DNSNames = []string{"p2-g2.internal"} }),
		"ip":      fleetPin(t, seat, func(c *x509.Certificate) { c.IPAddresses = []net.IP{net.ParseIP(seat.IP)} }),
		"client":  fleetPin(t, seat, func(c *x509.Certificate) { c.ExtKeyUsage = append(c.ExtKeyUsage, x509.ExtKeyUsageClientAuth) }),
	} {
		if _, err := guestRoots(seat, p); err == nil {
			t.Errorf("accepted %s", key)
		}
	}
}

type fleetCloud func(context.Context, Seat) (string, error)

func (f fleetCloud) State(ctx context.Context, seat Seat) (string, error) { return f(ctx, seat) }
func (f fleetCloud) Start(context.Context, Seat) error                    { panic("enrollment must never power on a VM") }

func enablePool(t *testing.T, base *Service, seat Seat) *Service {
	t.Helper()
	cfg := Config{Tailnet: base.tailnet, ControllerIP: base.ip, Seats: base.Seats(), Enrollment: &EnrollmentConfig{Pool: []PoolSlot{{Slot: seat.Slot, Generation: seat.Generation, IP: seat.IP}}}}
	s, err := New(cfg, base.cloud, base.who, tls.Certificate{}, nil, base.dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestAddSeatIsolation(t *testing.T) {
	s, first, _, original, _ := fixture(t)
	seat, device := secondAssignment()
	pin := fleetPin(t, seat, nil)
	ctx := t.Context()
	if s.AddSeat(ctx, seat, pin) == nil {
		t.Fatal("enrollment disabled")
	}
	s = enablePool(t, s, seat)
	for _, state := range []string{"terminated", "shutting-down", ""} {
		s.cloud = fleetCloud(func(context.Context, Seat) (string, error) {
			if state == "" {
				return "", errors.New("unverified")
			}
			return state, nil
		})
		if s.AddSeat(ctx, seat, pin) == nil || s.VerifyDevice(*device) == nil {
			t.Fatal("admitted without verified EC2 identity")
		}
	}
	checked := 0
	s.cloud = fleetCloud(func(_ context.Context, got Seat) (string, error) {
		if got.Instance != seat.Instance || !got.requireGrant {
			t.Fatal("unexpected assignment")
		}
		checked++
		return "stopped", nil
	})
	other := seat
	other.IP = deployment.PrimaryNetwork + ".134"
	if s.AddSeat(ctx, other, pin) == nil || checked != 0 {
		t.Fatal("unapproved IP reached AWS")
	}
	other = seat
	other.Size = "large"
	if s.AddSeat(ctx, other, pin) == nil || checked != 0 {
		t.Fatal("unapproved size reached AWS")
	}
	other = seat
	other.Node = first.Node
	if s.AddSeat(ctx, other, pin) == nil || checked != 0 {
		t.Fatal("node conflict reached AWS")
	}
	if err := s.AddSeat(ctx, seat, pin); err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyDevice(*device); err != nil {
		t.Fatal(err)
	}
	if s.VerifyDevice(*original) != nil || post(s, device, "status", current).Code != 403 {
		t.Fatal("cross-user isolation lost")
	}
	if err := s.AddSeat(ctx, seat, pin); err != nil {
		t.Fatal(err)
	}
	if s.AddSeat(ctx, seat, fleetPin(t, seat, nil)) == nil || s.AddSeat(ctx, other, pin) == nil || checked != 1 {
		t.Fatal("changed binding or repeated admission")
	}
	snapshot := s.Seats()
	if len(snapshot) != 2 {
		t.Fatal(snapshot)
	}
	for i := range snapshot {
		snapshot[i].Node = "changed"
	}
	if s.lookup(device).Node != seat.Node || s.lookup(original).Node != "node1" {
		t.Fatal("mutable assignment exposed")
	}
}

func TestEmptyFleetAndLiveGrant(t *testing.T) {
	base, _, cloud, _, peer := fixture(t)
	seat, device := secondAssignment()
	cfg := Config{Tailnet: base.tailnet, ControllerIP: base.ip}
	if _, err := New(cfg, cloud, base.who, tls.Certificate{}, nil, base.dir); err == nil {
		t.Fatal("empty fleet accepted without an enrollment pool")
	}
	cfg.Enrollment = &EnrollmentConfig{Pool: []PoolSlot{{Slot: seat.Slot, Generation: seat.Generation, IP: seat.IP}}}
	s, err := New(cfg, cloud, base.who, tls.Certificate{}, nil, base.dir)
	if err != nil {
		t.Fatal(err)
	}
	cloud.power = "stopped"
	if err := s.AddSeat(t.Context(), seat, fleetPin(t, seat, nil)); err != nil {
		t.Fatal(err)
	}
	peer.Node.StableID = tailcfg.StableNodeID(seat.Node)
	peer.Node.User = tailcfg.UserID(seat.UserID)
	peer.UserProfile.ID = peer.Node.User
	peer.UserProfile.LoginName = seat.Login
	if post(s, device, "status", current).Code != 403 {
		t.Fatal("grant required on new seat")
	}
	peer.CapMap = tailcfg.PeerCapMap{enrollmentCapability: nil}
	if post(s, device, "status", current).Code != 200 {
		t.Fatal("matching grant and device rejected")
	}
	peer.CapMap = nil
	if post(s, device, "open", current).Code != 403 || cloud.starts != 0 || cloud.stateCalls != 2 {
		t.Fatal("revoked grant reached cloud provider")
	}
}

func TestAddSeatConcurrentConflict(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s, _, _, original, _ := fixture(t)
		seat, device := secondAssignment()
		pin := fleetPin(t, seat, nil)
		s = enablePool(t, s, seat)
		release := make(chan struct{})
		var waiting atomic.Int32
		s.cloud = fleetCloud(func(ctx context.Context, got Seat) (string, error) {
			if got.UserID == seat.UserID {
				waiting.Add(1)
				<-release
			}
			return "stopped", nil
		})
		done := make(chan error, 2)
		for _, owner := range []string{"owner2", "owner3"} {
			candidate := seat
			candidate.Owner = owner
			go func() { done <- s.AddSeat(t.Context(), candidate, pin) }()
		}
		synctest.Wait()
		if waiting.Load() != 2 || len(s.Seats()) != 1 || s.VerifyDevice(*device) == nil || post(s, original, "status", current).Code != 200 {
			t.Fatal("premature publication or blocked existing customer")
		}
		close(release)
		for range 20 {
			s.VerifyDevice(*device)
			s.Seats()
		}
		first, second := <-done, <-done
		if (first == nil) == (second == nil) || len(s.Seats()) != 2 {
			t.Fatal("exactly one assignment should win")
		}
	})
}

func TestDynamicSeatMonitoring(t *testing.T) {
	t.Setenv(deployment.OTLPEnv, "")
	synctest.Test(t, func(t *testing.T) {
		s, _, _, _, _ := fixture(t)
		seat, dev := secondAssignment()
		pin := fleetPin(t, seat, nil)
		s = enablePool(t, s, seat)
		if err := os.WriteFile((&machine{Seat: seat}).sleepMarker(s.dir), nil, 0600); err != nil {
			t.Fatal(err)
		}
		var checks atomic.Int32
		s.cloud = fleetCloud(func(_ context.Context, got Seat) (string, error) {
			if got.Slot == seat.Slot {
				checks.Add(1)
			}
			return "pending", nil // No CloudWatch network I/O.
		})
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		s.Run(ctx)
		if err := s.AddSeat(ctx, seat, pin); err != nil {
			t.Fatal(err)
		}
		s.Run(ctx)
		if err := s.AddSeat(ctx, seat, pin); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		if !s.lookup(dev).sleepRequested || checks.Load() != 2 {
			t.Fatal("expected replayed marker, one admission and immediate sample", checks.Load())
		}
		// Check between samples. For .133, 61 seconds is exactly the
		// second periodic tick, so cancellation there races the sample.
		time.Sleep(time.Until(nextSample(time.Now(), seat.IP)) + time.Second)
		if checks.Load() != 3 {
			t.Fatal("missing or duplicated periodic sample", checks.Load())
		}
		cancel()
		time.Sleep(time.Minute)
		if checks.Load() != 3 {
			t.Fatal("sampler did not stop")
		}
	})
}
