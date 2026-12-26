//go:build integration

package client

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/probelabs/miso/internal/controller"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// Use the production client, both TLS endpoints, a real disposable Mac
// enrollment and the Python provisioner. Only Tailscale and AWS are fixtures.
func TestTwoCommandEnrollment(t *testing.T) {
	python := os.Getenv("MISO_TEST_WORKER_PYTHON")
	if python == "" || os.Getenv("MISO_TEST_KEYCHAIN") != "1" {
		t.Skip("requires disposable Mac Keychain and Python provisioner dependencies")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	mac, exchange := t.TempDir(), t.TempDir()
	if err := os.Chmod(mac, 0700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{"requests", "ready"} {
		if err := os.Mkdir(filepath.Join(exchange, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	server, ca := testCert(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	cloud := new(offlineCloud)
	cfg := controller.Config{Tailnet: "tailnet-id", ControllerIP: "10.90.40.36", Enrollment: &controller.EnrollmentConfig{Pool: []controller.PoolSlot{{Slot: "pilot02", Generation: "g1", IP: "10.90.40.133"}}}}
	who := func(context.Context, string) (*apitype.WhoIsResponse, error) {
		return &apitype.WhoIsResponse{
			Node:        &tailcfg.Node{StableID: "n2", User: 2, KeyExpiry: time.Now().Add(time.Hour), Addresses: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}},
			UserProfile: &tailcfg.UserProfile{ID: 2, LoginName: "two@example.org"}, CapMap: tailcfg.PeerCapMap{"example.org/miso": nil}}, nil
	}
	backend, err := controller.New(cfg, cloud, who, server, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	const addr = "100.68.90.2:443"
	signup, err := backend.NewEnrollment(cfg, exchange, addr, ca)
	if err != nil {
		t.Fatal(err)
	}
	start := func(h http.Handler, verify func(tls.ConnectionState) error) string {
		s := httptest.NewUnstartedServer(h)
		s.TLS = &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13, SessionTicketsDisabled: true, VerifyConnection: verify, Certificates: []tls.Certificate{server}}
		s.StartTLS()
		t.Cleanup(s.Close)
		return s.Listener.Addr().String()
	}
	register := start(signup, nil)
	control := start(backend, backend.VerifyDevice)
	network := taggedFixture(t)
	network.target = register
	op, err := parse([]string{"machine", "create", "--trust=tailnet", "--tailnet=org"})
	if err != nil {
		t.Fatal(err)
	}
	discovered, err := discoveredEnrollment(ctx, mac, network, op)
	if err != nil || discovered.Address != addr || discovered.ServerCA != ca {
		t.Fatal("controller discovery failed", err)
	}
	if _, err := prepareRequest(ctx, mac); err != nil {
		t.Fatal(err)
	}
	pub, key, err := requestKey(ctx, mac, filepath.Join(mac, "public.json"))
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	defer cleanupOnboardingKey(t, pub.Certificate)
	connect := func(c Config, k ed25519.PrivateKey) *Client {
		conf, e := c.TLS(k)
		if e != nil {
			t.Fatal(e)
		}
		cli := New(c, conf)
		cli.http.Transport.(*http.Transport).DialContext = func(ctx context.Context, network, target string) (net.Conn, error) {
			if target == addr {
				target = control
			} else if target == "100.68.90.2:8443" {
				target = register
			} else {
				return nil, net.InvalidAddrError(target)
			}
			return (&net.Dialer{}).DialContext(ctx, network, target)
		}
		return cli
	}
	discovered.ClientCert = pub.Certificate
	cli := connect(discovered, key)
	if err := cli.verifyStatus(ctx); err == nil {
		t.Fatal("unregistered device reached control API")
	}
	done := make(chan error, 1)
	go func() {
		// Consume the exact Go reservation and lease with the isolated AWS fixture.
		cmd := exec.CommandContext(ctx, python, "-B", "-c", `
import sys, time, os
from pathlib import Path
from test_selfservice import ProvisionerTest, worker
os.umask(0o077)
exchange=Path(sys.argv[1])
f=ProvisionerTest()
try:
    f.setUp()
    while not (exchange/"requests"/"pilot02.lease").exists():
        time.sleep(0.02)
    for _ in range(2):
        worker.run(f.root,exchange/"requests",exchange/"ready")
    f.cf.create_stack.assert_called_once()
finally:
    f.doCleanups()
`, exchange)
		cmd.Dir = "../../tools"
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Logf("worker fixture: %s", out)
			done <- err
			cancel()
			return
		}
		signup.Reconcile(ctx)
		done <- nil
	}()
	raw, err := cli.enroll(ctx, pub)
	if err != nil {
		cancel()
	}
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if err != nil {
		t.Fatal(err)
	}
	c, err := activateRequest(ctx, mac, raw, func(ctx context.Context, c Config, k ed25519.PrivateKey) error {
		return connect(c, k).verifyStatus(ctx)
	})
	if err != nil || c.Slot != "pilot02" || !c.DeviceAccount || len(backend.Seats()) != 1 || cloud.starts.Load() != 0 {
		t.Fatal("bad enrollment", err)
	}
	assigned := connect(c, key)
	if _, err := assigned.Do(ctx, "create", Request{}); err != nil || cloud.starts.Load() != 0 {
		t.Fatal("create replay woke a guest", err)
	}
	if _, err := assigned.Do(ctx, "open", Request{}); err != nil || cloud.starts.Load() != 1 {
		t.Fatal("explicit open failed", err)
	}
}
