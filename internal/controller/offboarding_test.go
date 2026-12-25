//go:build integration

package controller

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TykTechnologies/miso/internal/deployment"
	"github.com/TykTechnologies/miso/internal/guest"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

type offboardingCloud struct {
	stateCalls atomic.Int32
}

func (c *offboardingCloud) State(context.Context, Seat) (string, error) {
	c.stateCalls.Add(1)
	return "running", nil
}

func (*offboardingCloud) Start(context.Context, Seat) error {
	return fmt.Errorf("unexpected start during SSH relay")
}

// Bind each client to its own loopback IP so WhoIs can identify simultaneous
// connections independently of their device certificates, including on recheck.
func TestSSHOffboardingIsolation(t *testing.T) {
	if os.Getenv("MISO_TEST_SSH_REVOKE") != "1" {
		t.Skip("set MISO_TEST_SSH_REVOKE=1 in an isolated Linux network namespace")
	}
	type peer struct {
		seat      Seat
		device    tls.Certificate
		listener  *net.TCPListener
		revoked   atomic.Bool
		checks    atomic.Int32
		rechecked chan struct{}
	}
	peers := make(map[netip.Addr]*peer)
	cfg := Config{Tailnet: "test", ControllerIP: primaryIP}
	enroll := func(i int) *peer {
		t.Helper()
		ip := net.IPv4(127, 0, 0, byte(i))
		listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: ip, Port: 22})
		if err != nil {
			t.Fatalf("cannot reserve synthetic guest %s:22: %v", ip, err)
		}
		t.Cleanup(func() { listener.Close() })
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i)), NotBefore: time.Now().Add(-time.Minute),
			NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
		der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
		if err != nil {
			t.Fatal(err)
		}
		seat := Seat{Slot: fmt.Sprintf("p%d", i), Generation: "g1", Owner: fmt.Sprintf("owner%d", i),
			Instance: fmt.Sprintf("i-%017d", i), IP: fmt.Sprintf(deployment.PrimaryNetwork+".%d", 131+i), Size: "standard",
			Login: fmt.Sprintf("test%d@"+deployment.Domain, i), Node: fmt.Sprintf("node%d", i), UserID: int64(i),
			DeviceSHA256: fmt.Sprintf("%x", sha256.Sum256(der))}
		p := &peer{seat: seat, listener: listener, device: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, rechecked: make(chan struct{})}
		peers[netip.MustParseAddr(ip.String())] = p
		cfg.Seats = append(cfg.Seats, seat)
		return p
	}
	a, b := enroll(1), enroll(2)
	who := func(_ context.Context, addr string) (*apitype.WhoIsResponse, error) {
		ip := netip.MustParseAddrPort(addr).Addr()
		p := peers[ip]
		if p == nil {
			return nil, fmt.Errorf("unexpected peer %s", ip)
		}
		if p.checks.Add(1) == 2 {
			close(p.rechecked)
		}
		uid := tailcfg.UserID(p.seat.UserID)
		return &apitype.WhoIsResponse{
			Node: &tailcfg.Node{User: uid, StableID: tailcfg.StableNodeID(p.seat.Node), Expired: p.revoked.Load(),
				KeyExpiry: time.Now().Add(time.Hour), Addresses: []netip.Prefix{netip.PrefixFrom(ip, 32)}},
			UserProfile: &tailcfg.UserProfile{ID: uid, LoginName: p.seat.Login},
		}, nil
	}
	c := new(offboardingCloud)
	s, err := New(cfg, c, who, tls.Certificate{}, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for ip, p := range peers {
		m := s.fleet[p.seat.DeviceSHA256]
		m.IP = ip.String()
		m.call = func(context.Context, string, any) (guest.Status, error) {
			return guest.Status{Generation: p.seat.Generation, State: "ready"}, nil
		}
	}
	srv := httptest.NewUnstartedServer(s)
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, VerifyConnection: s.VerifyDevice, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	connect := func(p *peer, want int) (net.Conn, net.Conn) {
		t.Helper()
		dialer := &net.Dialer{LocalAddr: &net.TCPAddr{IP: p.listener.Addr().(*net.TCPAddr).IP}, Timeout: 5 * time.Second}
		conn, err := tls.DialWithDialer(dialer, "tcp4", srv.Listener.Addr().String(), &tls.Config{
			RootCAs: roots, Certificates: []tls.Certificate{p.device}, MinVersion: tls.VersionTLS13,
		})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		req, err := http.NewRequest("POST", srv.URL+"/v1/me/ssh", strings.NewReader(current))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Connection", "Upgrade")
		req.Header.Set("Upgrade", "ssh")
		if err := req.Write(conn); err != nil {
			t.Fatal(err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(conn), req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("%s upgrade: got %d, want %d", p.seat.Slot, resp.StatusCode, want)
		}
		if want != http.StatusSwitchingProtocols {
			return nil, nil
		}
		p.listener.SetDeadline(time.Now().Add(5 * time.Second))
		up, err := p.listener.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { up.Close() })
		return conn, up
	}
	send := func(from, to net.Conn, msg string) {
		t.Helper()
		from.SetWriteDeadline(time.Now().Add(5 * time.Second))
		to.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(from, msg); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(msg))
		if _, err := io.ReadFull(to, buf); err != nil || string(buf) != msg {
			t.Fatalf("relay got %q, want %q: %v", buf, msg, err)
		}
	}

	clientA, guestA := connect(a, http.StatusSwitchingProtocols)
	clientB, guestB := connect(b, http.StatusSwitchingProtocols)
	send(clientA, guestA, "from A")
	send(clientB, guestB, "from B")
	a.revoked.Store(true)
	// Wait for the real 45-second periodic checks before making any new
	// requests, so a reconnect cannot satisfy the recheck assertions.
	timeout := time.After(55 * time.Second)
	for _, p := range []*peer{a, b} {
		select {
		case <-p.rechecked:
		case <-timeout:
			t.Fatalf("no identity recheck for %s", p.seat.Slot)
		}
	}
	for _, conn := range []net.Conn{clientA, guestA} {
		conn.SetReadDeadline(time.Now().Add(3 * time.Second))
		if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
			t.Fatalf("revoked relay did not close: %v", err)
		}
	}
	connect(a, http.StatusForbidden)
	if calls := c.stateCalls.Load(); calls != 2 {
		t.Fatalf("revoked reconnect reached cloud: %d state calls", calls)
	}
	send(guestB, clientB, "B still connected")
	send(clientB, guestB, "reply from B")
	freshB, upstreamB := connect(b, http.StatusSwitchingProtocols)
	send(freshB, upstreamB, "B reconnected")
}
