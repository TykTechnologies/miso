package controller

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TykTechnologies/miso/internal/deployment"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

func TestSharedEnrollmentAtScale(t *testing.T) {
	base, fixed, _, _, _ := fixture(t)
	cfg := Config{Tailnet: base.tailnet, ControllerIP: base.ip, Enrollment: &EnrollmentConfig{}}

	// Fill the entire shared subnet with nine existing seats and 50 new ones.
	ip := netip.MustParseAddr(fixed.IP)
	for i := range 59 {
		slot := fmt.Sprintf("p%02d", i+1)
		if i < 9 {
			s := fixed.Seat
			s.Slot, s.IP, s.UserID = slot, ip.String(), int64(i+1)
			s.Owner, s.Node, s.Login = "owner"+slot, "node"+slot, slot+fixed.Login
			s.Instance, s.DeviceSHA256 = fmt.Sprintf("i-%017x", i+1), fmt.Sprintf("%064x", i+1)
			cfg.Seats = append(cfg.Seats, s)
		} else {
			cfg.Enrollment.Pool = append(cfg.Enrollment.Pool, PoolSlot{slot, "g1", ip.String()})
		}
		ip = ip.Next()
	}

	exerciseEnrollmentPool(t, cfg)
}

func exerciseEnrollmentPool(t *testing.T, cfg Config) {
	t.Helper()
	t.Setenv(deployment.OTLPEnv, "")
	users := len(cfg.Enrollment.Pool)
	dir := t.TempDir()
	type client struct {
		addr, body string
		conn       *tls.ConnectionState
	}
	clients := make([]client, users+1) // One more eligible user than available slots.
	peers := map[string]*apitype.WhoIsResponse{}
	for i := range clients {
		addr := fmt.Sprintf("100.70.0.%d:2323", i+1)
		id := tailcfg.UserID(100 + i)
		peers[addr] = &apitype.WhoIsResponse{
			Node: &tailcfg.Node{User: id, StableID: tailcfg.StableNodeID(fmt.Sprintf("new%d", i)), KeyExpiry: time.Now().Add(time.Hour),
				Addresses: []netip.Prefix{netip.PrefixFrom(netip.MustParseAddrPort(addr).Addr(), 32)}},
			UserProfile: &tailcfg.UserProfile{ID: id, LoginName: fmt.Sprintf("new%d@"+deployment.Domain, i)},
			CapMap:      tailcfg.PeerCapMap{enrollmentCapability: nil},
		}
		d, conn := signupDevice(t)
		body, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		clients[i] = client{addr, string(body), conn}
	}
	who := func(_ context.Context, addr string) (*apitype.WhoIsResponse, error) { return peers[addr], nil }
	cloud := fleetCloud(func(context.Context, Seat) (string, error) { return "stopped", nil })
	exchange := t.TempDir()
	for _, part := range []string{"requests", "ready"} {
		if err := os.Mkdir(filepath.Join(exchange, part), 0700); err != nil {
			t.Fatal(err)
		}
	}
	start := func() *Enrollment {
		t.Helper()
		s, err := New(cfg, cloud, who, tls.Certificate{}, nil, dir)
		if err != nil {
			t.Fatal(err)
		}
		e, err := s.NewEnrollment(cfg, exchange, "100.68.90.1:443", "controller-identity")
		if err != nil {
			t.Fatal(err)
		}
		return e
	}
	request := func(h http.Handler, path, body, addr string, conn *tls.ConnectionState, want int) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.RemoteAddr, r.TLS = addr, conn
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Errorf("%s from %s: HTTP %d, want %d", path, addr, w.Code, want)
		}
		return w
	}

	e := start()
	// Release both attempts for every identity together. Slot order is unspecified.
	begin := make(chan struct{})
	var wg sync.WaitGroup
	for _, c := range clients[:users] {
		for range 2 {
			wg.Go(func() {
				<-begin
				request(e, "/v1/enroll", c.body, c.addr, c.conn, 202)
			})
		}
	}
	close(begin)
	wg.Wait()
	if len(e.claims) != users {
		t.Fatalf("got %d claims for %d users", len(e.claims), users)
	}
	extra := clients[users]
	request(e, "/v1/enroll", extra.body, extra.addr, extra.conn, 429)
	claims := maps.Clone(e.claims)
	e = start()
	if !maps.Equal(e.claims, claims) {
		t.Fatal("restart changed pending assignments")
	}

	// Simulate the provisioner publishing one distinct guest and host key per claim.
	expected := map[string]provisioned{}
	for slot, q := range claims {
		s := q.Seat
		seat := Seat{Slot: slot, Generation: s.Generation, Owner: s.Owner, IP: s.IP, Size: s.Size,
			Login: s.Login, Node: s.Node, UserID: s.UserID, DeviceSHA256: q.Device.fingerprint(), Instance: fmt.Sprintf("i-%017x", s.UserID)}
		host, _ := signupDevice(t)
		out := provisioned{seat, host.SSH, fleetPin(t, seat, nil)}
		expected[seat.DeviceSHA256] = out
		raw, err := json.Marshal(out)
		if err != nil {
			t.Fatal(err)
		}
		if err := publishRecord(filepath.Join(e.ready, slot+".json"), raw, false); err != nil {
			t.Fatal(err)
		}
	}
	for pass := range 2 {
		if pass == 1 {
			e = start()
		}
		e.Reconcile(t.Context())
		if got, want := len(e.service.Seats()), len(cfg.Seats)+users; got != want {
			t.Fatalf("pass %d: got %d seats, want %d", pass, got, want)
		}
		request(e, "/v1/enroll", extra.body, extra.addr, extra.conn, 429)
		for i, c := range clients[:users] {
			want := expected[certificateID(c.conn)]
			w := request(e, "/v1/enroll", c.body, c.addr, c.conn, 200)
			var got map[string]string
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || got["slot"] != want.Seat.Slot || got["ssh_host_public_key"] != want.HostKey {
				t.Fatalf("pass %d: wrong handoff for %s", pass, c.addr)
			}
			request(e.service, "/v1/me/status", current, c.addr, c.conn, 200)
			other := clients[(i+1)%users]
			request(e.service, "/v1/me/status", current, other.addr, c.conn, 403)
			request(e, "/v1/enroll", c.body, other.addr, c.conn, 409)
		}
	}
}

func TestSampleOffsets(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 17, 123, time.UTC)
	times := map[time.Time]bool{}
	for i := 132; i <= 190; i++ {
		ip := fmt.Sprintf("10.0.0.%d", i)
		tick := nextSample(now, ip)
		if times[tick] || !tick.After(now) || tick.Sub(now) > time.Minute || nextSample(tick, ip).Sub(tick) != time.Minute {
			t.Fatal(ip, tick)
		}
		times[tick] = true
	}
}
