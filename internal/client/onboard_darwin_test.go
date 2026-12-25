//go:build integration

package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TykTechnologies/miso/internal/controller"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

// The staged request identifies the disposable Keychain item even when
// preparation fails after insertion. Never delete by service or seat alone.
func cleanupOnboardingKey(t *testing.T, certPEM string) {
	t.Helper()
	account, err := deviceAccount(certPEM)
	block, _ := pem.Decode([]byte(certPEM))
	if err != nil || account == "" || block == nil {
		t.Error("cannot identify disposable Keychain account")
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Error("invalid disposable device certificate")
		return
	}
	// t.Context is already cancelled when test cleanups run.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	command := func(action string, extra ...string) *exec.Cmd {
		args := []string{action + "-generic-password", "-s", service, "-a", account}
		return exec.CommandContext(ctx, "/usr/bin/security", append(args, extra...)...)
	}
	absent := func(err error) bool {
		exit, ok := err.(*exec.ExitError)
		return ok && exit.ExitCode() == 44
	}
	out, err := command("find", "-w").Output()
	defer clear(out)
	if absent(err) {
		return
	}
	key, parseErr := parseKey(out)
	defer clear(key)
	if err != nil || parseErr != nil || !key.Public().(ed25519.PublicKey).Equal(cert.PublicKey) {
		t.Error("refusing to delete an unverified Keychain item")
		return
	}
	if err := command("delete").Run(); err != nil {
		t.Errorf("remove disposable Keychain item: %v", err)
	}
	if !absent(command("find").Run()) {
		t.Error("could not verify disposable Keychain item removal")
	}
}

func TestMacOnboarding(t *testing.T) {
	python := os.Getenv("MISO_TEST_RENEW_PYTHON")
	if os.Getenv("MISO_TEST_KEYCHAIN") != "1" || python == "" {
		t.Skip("set MISO_TEST_KEYCHAIN=1 and MISO_TEST_RENEW_PYTHON to a Python interpreter with cryptography")
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	ctx := t.Context()
	public := filepath.Join(dir, "public.json")
	var request struct {
		Cert string `json:"client_cert_pem"`
		SSH  string `json:"ssh_public_key"`
	}
	// Register before the first Keychain write. Keep the initial certificate
	// in memory too, in case a failed retry replaces or removes the request.
	t.Cleanup(func() {
		certs := map[string]bool{}
		if request.Cert != "" {
			certs[request.Cert] = true
		}
		for _, path := range []string{public, filepath.Join(dir, "request.pending", "public.json")} {
			raw, err := os.ReadFile(path)
			if os.IsNotExist(err) {
				continue
			}
			var staged Config
			if err != nil || json.Unmarshal(raw, &staged) != nil || staged.ClientCert == "" {
				t.Error("could not identify staged disposable request")
				continue
			}
			certs[staged.ClientCert] = true
		}
		for cert := range certs {
			cleanupOnboardingKey(t, cert)
		}
	})
	read := func(path string) []byte {
		t.Helper()
		if err := securePath(path, false); err != nil {
			t.Fatal(err)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if _, err := prepareWithStore(ctx, dir, func(Config, context.Context, ed25519.PrivateKey) error { return context.Canceled }); !errors.Is(err, context.Canceled) {
		t.Fatal("did not simulate denied Keychain write", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 0 {
		t.Fatal("failed enrollment left partial files")
	}
	if _, err := prepareRequest(ctx, dir); err != nil {
		t.Fatal("prepare device", err)
	}
	first := read(public)
	var fields map[string]json.RawMessage
	if json.Unmarshal(first, &request) != nil || json.Unmarshal(first, &fields) != nil || len(fields) != 2 || request.Cert == "" || request.SSH == "" {
		t.Fatal("public request must contain only a client certificate and an SSH public key")
	}
	identity := filepath.Join(dir, "id_ed25519")
	keyHash := sha256.Sum256(read(identity))
	if _, err := prepareRequest(ctx, dir); err != nil {
		t.Fatal("retry preparation", err)
	}
	if !bytes.Equal(first, read(public)) || keyHash != sha256.Sum256(read(identity)) {
		t.Fatal("retry changed the device request or SSH key")
	}
	for _, name := range []string{"device.seed", "request.pending", "config.json"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("unexpected %s after preparation", name)
		}
	}
	pub, err := exec.CommandContext(ctx, "/usr/bin/ssh-keygen", "-y", "-P", "", "-f", identity).Output()
	parts := strings.Fields(string(pub))
	if err != nil || len(parts) < 2 || strings.Join(parts[:2], " ") != request.SSH {
		t.Fatal("SSH key does not match the public request")
	}

	operator := t.TempDir()
	input := filepath.Join(operator, "assignment.json")
	out := filepath.Join(operator, "approved")
	requestHash := sha256.Sum256(first)
	assignment := map[string]any{
		"Slot": fmt.Sprintf("test-%x", requestHash[:8]), "Generation": "g1", "Owner": "test-owner",
		"IP": "10.90.40.132", "Size": "standard", "Login": "test@example.org", "UserID": 3, "Node": "test-node",
	}
	if err := saveRenewal(input, assignment); err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, python, "-B", "../../tools/enroll.py", "prepare", out, "--new-controller", "--assignment", input, "--public", public, "--address", "100.68.90.2:443")
	if err := cmd.Run(); err != nil {
		t.Fatal("operator prepare", err)
	}
	var approved Config
	var seat controller.Seat
	var relay struct {
		Cert []byte `json:"server_cert_pem"`
		Key  []byte `json:"server_key_pem"`
	}
	if json.Unmarshal(read(filepath.Join(out, "client.json")), &approved) != nil ||
		json.Unmarshal(read(filepath.Join(out, "seat.json")), &seat) != nil ||
		json.Unmarshal(read(filepath.Join(out, "relay.json")), &relay) != nil {
		t.Fatal("invalid operator output")
	}
	defer clear(relay.Key)
	server, err := tls.X509KeyPair(relay.Cert, relay.Key)
	if err != nil {
		t.Fatal("invalid synthetic controller credentials")
	}
	seat.Instance = "i-00000000000000001"
	cloud := new(offlineCloud)
	who := func(context.Context, string) (*apitype.WhoIsResponse, error) {
		uid := tailcfg.UserID(seat.UserID)
		return &apitype.WhoIsResponse{
			Node:        &tailcfg.Node{StableID: tailcfg.StableNodeID(seat.Node), User: uid, KeyExpiry: time.Now().Add(time.Hour), Addresses: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}},
			UserProfile: &tailcfg.UserProfile{ID: uid, LoginName: seat.Login},
		}, nil
	}
	backend, err := controller.New(controller.Config{Tailnet: "test", ControllerIP: "10.90.40.36", Seats: []controller.Seat{seat}}, cloud, who, server, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.URL.Path != "/v1/me/status" {
			t.Error("unexpected request during activation")
			http.Error(w, "status only", http.StatusForbidden)
			return
		}
		backend.ServeHTTP(w, r)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAnyClientCert, VerifyConnection: backend.VerifyDevice, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	// Preserve the operator's pins and saved tailnet address. Only the
	// transport used for the status check points at the loopback listener.
	if approved.Address != "100.68.90.2:443" {
		t.Fatal("missing approved controller address")
	}
	raw, err := json.Marshal(approved)
	if err != nil {
		t.Fatal(err)
	}
	// Substituting a different locally generated key must not yield a valid request.
	original := filepath.Join(dir, "original")
	if err := os.Rename(identity, original); err != nil {
		t.Fatal(err)
	}
	if err := exec.CommandContext(ctx, "/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-C", "", "-N", "", "-f", identity).Run(); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareRequest(ctx, dir); err == nil {
		t.Fatal("unrelated SSH key accepted")
	}
	if err := os.Rename(original, identity); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(identity + ".pub"); err != nil {
		t.Fatal(err)
	}
	never := func(context.Context, Config, ed25519.PrivateKey) error {
		t.Fatal("invalid local assignment reached controller")
		return nil
	}
	for _, change := range []func(*Config){
		func(c *Config) { c.Address = "127.0.0.1:443" },
		func(c *Config) { c.ClientCert = c.ServerCA },
		func(c *Config) { c.HostKey = request.SSH },
		func(c *Config) { c.ServerCA += c.ServerCA },
		func(c *Config) { c.ServerCA = c.ClientCert },
		func(c *Config) { c.DeviceAccount = true },
	} {
		invalid := approved
		change(&invalid)
		body, _ := json.Marshal(invalid)
		if _, err := activateRequest(ctx, dir, body, never); err == nil {
			t.Fatal("accepted mismatched handoff")
		}
	}
	if _, err := activateRequest(ctx, dir, raw, func(context.Context, Config, ed25519.PrivateKey) error { return ErrUnauthorized }); !errors.Is(err, ErrUnauthorized) {
		t.Fatal("failed enrollment did not return identity denial", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "config.json")); !os.IsNotExist(err) {
		t.Fatal("partial enrollment installed")
	}
	pending := filepath.Join(dir, "request.pending")
	if err := os.Mkdir(pending, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(identity, filepath.Join(pending, "id_ed25519")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(public, filepath.Join(pending, "public.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := prepareRequest(ctx, dir); err != nil || !bytes.Equal(first, read(public)) {
		t.Fatal("interrupted request not recovered", err)
	}
	lock, err := enrollmentLock(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := prepareRequest(ctx, dir); err == nil {
		t.Error("concurrent enrollment succeeded")
	}
	if _, err := activateRequest(ctx, dir, raw, never); err == nil {
		t.Error("concurrent activation succeeded")
	}
	lock.Close()
	got, err := activateRequest(ctx, dir, raw, func(ctx context.Context, c Config, key ed25519.PrivateKey) error {
		pins := c
		pins.DeviceAccount = false
		if pins != approved {
			t.Fatal("activation changed the approved configuration")
		}
		c.Address = srv.Listener.Addr().String()
		return verifyRenewal(ctx, c, key)
	})
	if err != nil {
		t.Fatal("activation", err)
	}
	// The client marks the local Keychain lookup mode after approval.
	approved.DeviceAccount = true
	saved, err := parseConfig(read(filepath.Join(dir, "config.json")))
	if err != nil || saved != approved || got != approved || got.ClientCert != request.Cert {
		t.Fatal("saved configuration differs from approved enrollment")
	}
	key, err := got.keychainKey(ctx)
	defer clear(key)
	if err != nil {
		t.Fatal("activated Keychain lookup failed")
	}
	if _, err := got.TLS(key); err != nil {
		t.Fatal("activated Keychain identity failed validation")
	}
	if _, err := activateRequest(ctx, dir, raw, never); err == nil {
		t.Fatal("active enrollment replaced")
	}
	next := got
	next.ClientCert, err = deviceCertificate(key, time.Now().Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	k, err := next.keychainKey(ctx)
	defer clear(k)
	if err != nil || !key.Equal(k) {
		t.Fatal("renewed certificate lost Keychain identity")
	}
	if cloud.queries.Load() != 1 || cloud.starts.Load() != 0 {
		t.Fatal("activation must perform exactly one status check without waking the guest")
	}
}
