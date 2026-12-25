//go:build integration

package controller

import (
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

	"github.com/TykTechnologies/miso/internal/client"
	"github.com/TykTechnologies/miso/internal/deployment"
	"github.com/TykTechnologies/miso/internal/guest"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// Opt in because the real relay has a fixed 45-second identity check and
// dials port 22. Never connect to a local SSH service or require sudo.
func TestActiveSSHRevocation(t *testing.T) {
	t.Run("corporate identity", func(t *testing.T) { checkRelayClosure(t, false, false) })
	t.Run("device expiry", func(t *testing.T) { checkRelayClosure(t, true, false) })
}

func TestEnrollmentGrantRevocation(t *testing.T) {
	checkRelayClosure(t, false, true)
}

func checkRelayClosure(t *testing.T, expire, requireGrant bool) {
	if os.Getenv("MISO_TEST_SSH_REVOKE") != "1" {
		t.Skip("set MISO_TEST_SSH_REVOKE=1 to run the 45-second loopback test")
	}
	guest, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22})
	if err != nil {
		t.Skipf("cannot reserve loopback port 22: %v", err)
	}
	defer guest.Close()

	s, m, _, _, peer := fixture(t)
	m.IP = "127.0.0.1"
	m.requireGrant = requireGrant
	peer.Node.Addresses = []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	var revoked atomic.Bool
	var checks atomic.Int32
	s.who = func(ctx context.Context, addr string) (*apitype.WhoIsResponse, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		checks.Add(1)
		copy := *peer
		profile := *peer.UserProfile
		if requireGrant {
			if !revoked.Load() {
				copy.CapMap = tailcfg.PeerCapMap{enrollmentCapability: nil}
			}
		} else if revoked.Load() {
			profile.LoginName = "other@" + deployment.Domain
		}
		copy.UserProfile = &profile
		return &copy, nil
	}

	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	if expire {
		leaf.NotAfter = time.Now().Add(6 * time.Second).Truncate(time.Second)
	}
	der, err := x509.CreateCertificate(rand.Reader, leaf, leaf, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	m.DeviceSHA256 = fmt.Sprintf("%x", sha256.Sum256(der))
	s.fleet = map[string]*machine{m.DeviceSHA256: m}

	returned := make(chan struct{}, 2)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.ServeHTTP(w, r)
		returned <- struct{}{}
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, VerifyConnection: s.VerifyDevice, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
	srv.StartTLS()
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	api := client.New(client.Config{Generation: m.Generation, Address: srv.Listener.Addr().String()}, &tls.Config{
		RootCAs: roots, ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	ctx, cancel := context.WithTimeout(t.Context(), 60*time.Second)
	defer cancel()
	user, proxy := net.Pipe()
	defer user.Close()
	defer proxy.Close()
	done := make(chan error, 1)
	go func() {
		done <- api.Proxy(ctx, proxy, proxy)
		proxy.Close()
	}()
	guest.SetDeadline(time.Now().Add(5 * time.Second))
	upstream, err := guest.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer upstream.Close()
	send := func(from, to net.Conn, text string) {
		t.Helper()
		from.SetWriteDeadline(time.Now().Add(5 * time.Second))
		to.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, err := io.WriteString(from, text); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, len(text))
		if _, err := io.ReadFull(to, buf); err != nil || string(buf) != text {
			t.Fatalf("relay data %q: %v", buf, err)
		}
	}
	send(upstream, user, "SSH-2.0-synthetic-server\r\n")
	send(user, upstream, "SSH-2.0-synthetic-client\r\n")
	if checks.Load() != 1 || len(m.tunnels) != 1 || m.admitted.Load() != 1 {
		t.Fatal("expected one authorized upgraded connection")
	}

	wantChecks := int32(2)
	if expire {
		// No other changes. Both directions should close at expiry, well
		// before the next WhoIs check, even on an already upgraded stream.
		wantChecks = 1
	} else {
		revoked.Store(true)
	}
	select {
	case <-returned:
	case <-ctx.Done():
		t.Fatal("relay survived revocation")
	}
	if expire && (time.Now().Before(leaf.NotAfter) || time.Since(leaf.NotAfter) > 3*time.Second) {
		t.Fatal("SSH tunnel did not close at certificate expiry")
	}
	if checks.Load() != wantChecks || len(m.tunnels) != 0 || m.admitted.Load() != 0 {
		t.Fatalf("unexpected identity checks or live tunnel, got %d checks, %d tunnels", checks.Load(), len(m.tunnels))
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("proxy failed to close cleanly: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("client connection remained open")
	}
	upstream.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := upstream.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("guest side remained open: %v", err)
	}
	if expire {
		if _, err := api.Do(ctx, "status", client.Request{}); err != client.ErrUnauthorized {
			t.Fatalf("expired device read status: %v", err)
		}
		return
	}
	if err := api.Proxy(ctx, user, io.Discard); err != client.ErrUnauthorized {
		t.Fatalf("reconnect as different identity: %v", err)
	}
}

// Simulate the EC2 state lag after a successful sleep commit. The port can
// still accept TCP, but no client traffic may reach that draining guest.
func TestSSHWhileDraining(t *testing.T) {
	if os.Getenv("MISO_TEST_SSH_REVOKE") != "1" {
		t.Skip("requires an isolated Linux network namespace")
	}
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22})
	if err != nil {
		t.Skipf("cannot reserve loopback SSH port: %v", err)
	}
	defer listener.Close()
	s, m, c, conn, _ := fixture(t)
	m.IP = "127.0.0.1"
	var preflight bool
	m.call = func(_ context.Context, path string, _ any) (guest.Status, error) {
		if path == "status" {
			preflight = true
			return guest.Status{State: "ready"}, nil
		}
		if !preflight || path != "attach" {
			t.Fatalf("unexpected action %s", path)
		}
		return guest.Status{State: "draining", Reason: "committed"}, errBusy
	}
	r := httptest.NewRequest("POST", "https://test/v1/me/ssh", strings.NewReader(current))
	r.RemoteAddr, r.TLS = "100.70.0.1:3131", conn
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "ssh")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if w.Code != 409 || c.starts != 0 || len(m.tunnels) != 0 || m.admitted.Load() != 0 {
		t.Fatal("failed admission leaked a reservation, started or upgraded")
	}
	listener.SetDeadline(time.Now().Add(2 * time.Second))
	up, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer up.Close()
	up.SetReadDeadline(time.Now().Add(2 * time.Second))
	if n, err := up.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("expected immediate EOF without forwarding, got %d bytes, %v", n, err)
	}
}
