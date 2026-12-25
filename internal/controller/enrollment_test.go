package controller

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"github.com/TykTechnologies/miso/internal/deployment"
	"math/big"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"tailscale.com/tailcfg"
	"testing"
	"time"
)

func signupDevice(t *testing.T) (deviceRequest, *tls.ConnectionState) {
	t.Helper()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	c := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "device.internal"}, DNSNames: []string{"device.internal"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, c, c, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	ssh, _, _ := ed25519.GenerateKey(rand.Reader)
	return deviceRequest{string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), "ssh-ed25519 " + base64.StdEncoding.EncodeToString(append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), ssh...))}, &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{cert}}
}
func signup(e *Enrollment, d deviceRequest, state *tls.ConnectionState) *httptest.ResponseRecorder {
	data, _ := json.Marshal(d)
	r := httptest.NewRequest("POST", "/v1/enroll", bytes.NewReader(data))
	r.Header.Set("Content-Type", "application/json")
	r.TLS = state
	r.RemoteAddr = "100.70.0.1:2323"
	w := httptest.NewRecorder()
	e.ServeHTTP(w, r)
	return w
}
func TestEnrollmentLifecycle(t *testing.T) {
	t.Setenv(deployment.OTLPEnv, "")
	s, _, cloud, _, peer := fixture(t)
	cfg := Config{Tailnet: "T", ControllerIP: s.ip, Enrollment: &EnrollmentConfig{Pool: []PoolSlot{{"p1", "g2", deployment.PrimaryNetwork + ".133"}, {"p2", "g1", deployment.PrimaryNetwork + ".134"}}}}
	exchange := t.TempDir()
	for _, part := range []string{"requests", "ready"} {
		if err := os.Mkdir(filepath.Join(exchange, part), 0700); err != nil {
			t.Fatal(err)
		}
	}
	fresh := func() *Enrollment {
		b, err := New(cfg, cloud, s.who, tls.Certificate{}, nil, t.TempDir())
		if err != nil {
			t.Fatal(err)
		}
		e, err := b.NewEnrollment(cfg, exchange, "100.68.90.1:443", "controller-identity")
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	e := fresh()
	a, ca := signupDevice(t)
	b, cb := signupDevice(t)
	check := func(d deviceRequest, state *tls.ConnectionState, want int) {
		t.Helper()
		if got := signup(e, d, state); got.Code != want {
			t.Fatalf("got HTTP %d, want %d", got.Code, want)
		}
	}
	check(a, ca, 403)
	peer.CapMap = tailcfg.PeerCapMap{enrollmentCapability: nil}
	check(b, ca, 400)
	ca.DidResume = true
	check(a, ca, 403)
	ca.DidResume = false
	peer.Node.Expired = true
	check(a, ca, 403)
	peer.Node.Expired = false
	peer.Node.Tags = []string{"tag:service"}
	check(a, ca, 403)
	peer.Node.Tags = nil
	if len(e.claims) != 0 {
		t.Fatal("denied requests allocated capacity")
	}
	var wg sync.WaitGroup
	for range 24 {
		wg.Go(func() {
			if signup(e, a, ca).Code != 202 {
				t.Error("duplicate request failed")
			}
		})
	}
	wg.Wait()
	if len(e.claims) != 1 {
		t.Fatal("allocated more than once")
	}
	check(b, cb, 409)
	peer.Node.StableID = "node2"
	check(a, ca, 409)
	peer.UserProfile.ID = 4
	peer.Node.User = 4
	peer.UserProfile.LoginName = "two@" + deployment.Domain
	check(a, ca, 409)
	check(b, cb, 202)
	c, cc := signupDevice(t)
	peer.Node.StableID = "node3"
	peer.Node.User = 5
	peer.UserProfile.ID = 5
	peer.UserProfile.LoginName = "three@" + deployment.Domain
	check(c, cc, 429)
	e = fresh()
	if len(e.claims) != 2 {
		t.Fatal("lost reservations on restart")
	}
	peer.Node.StableID = "node1"
	peer.Node.User = 3
	peer.UserProfile.ID = 3
	peer.UserProfile.LoginName = "test@" + deployment.Domain
	check(a, ca, 202)
	request := e.claims["p1"]
	slot := request.Seat
	seat := Seat{Slot: slot.Slot, Generation: slot.Generation, Owner: slot.Owner, IP: slot.IP, Size: slot.Size, Login: slot.Login, Node: slot.Node, UserID: slot.UserID, DeviceSHA256: certificateID(ca), Instance: "i-00000000000000001"}
	pin := fleetPin(t, seat, nil)
	ready := filepath.Join(e.ready, "p1.json")
	write := func(seat Seat) {
		raw, _ := json.Marshal(provisioned{seat, c.SSH, pin})
		if err := publishRecord(ready, raw, true); err != nil {
			t.Fatal(err)
		}
		e.Reconcile(t.Context())
	}
	wrong := seat
	wrong.Generation = "old"
	write(wrong)
	check(a, ca, 202)
	wrong = seat
	wrong.UserID = 4
	write(wrong)
	check(a, ca, 202)
	if cloud.stateCalls != 0 {
		t.Fatal("untrusted output reached cloud")
	}
	write(seat)
	check(a, ca, 200)
	if got := signup(e, a, ca); strings.Contains(got.Body.String(), slot.Login) || strings.Contains(got.Body.String(), seat.Instance) || !strings.Contains(got.Body.String(), c.SSH) {
		t.Fatal("bad public handoff")
	}
	e = fresh()
	e.Reconcile(t.Context())
	check(a, ca, 200)
	if cloud.starts != 0 || len(e.service.Seats()) != 1 {
		t.Fatal("restart changed power or lost admission")
	}
	peer.CapMap = nil
	check(a, ca, 403)
	peer.CapMap = tailcfg.PeerCapMap{enrollmentCapability: nil}
	peer.UserProfile.ID = 4
	peer.Node.User = 4
	peer.Node.StableID = "node2"
	peer.UserProfile.LoginName = "two@" + deployment.Domain
	check(a, ca, 409)
	check(b, cb, 202)
	if err := publishRecord(filepath.Join(e.ready, "p2.error"), fmt.Append(nil, time.Now().Unix()), true); err != nil {
		t.Fatal(err)
	}
	check(b, cb, 503)
	if err := os.Remove(filepath.Join(e.requests, "p1.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.NewEnrollment(cfg, exchange, "100.68.90.1:443", "controller-identity"); err == nil {
		t.Fatal("orphaned receipt silently recycled")
	}
}
func TestEnrollmentPool(t *testing.T) {
	s, m, _, _, _ := fixture(t)
	c := Config{Tailnet: "T", ControllerIP: s.ip, Seats: []Seat{m.Seat}}
	for _, slot := range []PoolSlot{{"p1", "g9", deployment.PrimaryNetwork + ".140"}, {"p2", "g1", m.IP}, {"../tmp", "g1", deployment.PrimaryNetwork + ".140"}, {"p3", "g1", deployment.PrimaryNetwork + ".1"}} {
		c.Enrollment = &EnrollmentConfig{Pool: []PoolSlot{slot}}
		if c.validate() == nil {
			t.Fatal("invalid slot accepted", slot)
		}
	}
}
func TestEnrollmentTelemetry(t *testing.T) {
	raw, err := enrollmentBatch("pilot02", "g1", "reserved", time.Now())
	if err != nil || !bytes.Contains(raw, []byte("pilot02/g1/reserved")) {
		t.Fatal(err)
	}
	for _, bad := range []string{"login", "user_id", "client_cert", "cost_usd", "workstation.sample"} {
		if bytes.Contains(raw, []byte(bad)) {
			t.Fatal("unexpected field", bad)
		}
	}
}
