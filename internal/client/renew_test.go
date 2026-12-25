package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func renewalFixture(t *testing.T) (Config, string, ed25519.PrivateKey) {
	t.Helper()
	cfg := sampleConfig(t)
	_, cfg.ServerCA = testCert(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg.ClientCert, err = deviceCertificate(key, time.Now().Add(-31*24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := saveRenewal(filepath.Join(dir, "config.json"), cfg); err != nil {
		t.Fatal(err)
	}
	return cfg, dir, key
}

func TestRenewalRetry(t *testing.T) {
	cfg, dir, key := renewalFixture(t)
	if _, err := cfg.TLS(key); err == nil {
		t.Fatal("expired certificate authenticated")
	}
	read := func(name string) []byte {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := securePath(p, false); err != nil {
			t.Fatal(err)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	initial := read("config.json")
	var checkErr error
	checked := 0
	check := func(_ context.Context, c Config, k ed25519.PrivateKey) error {
		checked++
		if c.ClientCert == cfg.ClientCert || !k.Equal(key) {
			t.Fatal("incorrect candidate")
		}
		if _, err := c.TLS(k); err != nil {
			t.Fatal(err)
		}
		return checkErr
	}
	run := func() error {
		_, err := renew(t.Context(), dir, key, check)
		return err
	}
	if err := run(); err != nil || checked != 0 {
		t.Fatal("initial staging", err)
	}
	request := read("renewal.json")
	var req renewal
	if err := json.Unmarshal(request, &req); err != nil || req.Previous != cfg.ClientCert || req.Next == req.Previous {
		t.Fatal("invalid staged request", err)
	}
	for _, checkErr = range []error{ErrUnauthorized, ErrUnavailable, ErrGeneration} {
		if err := run(); !errors.Is(err, checkErr) || !bytes.Equal(initial, read("config.json")) || !bytes.Equal(request, read("renewal.json")) {
			t.Fatal("failed verification changed config or request", err)
		}
	}
	checkErr = nil
	if err := run(); err != nil {
		t.Fatal(err)
	}
	want := cfg
	want.ClientCert = req.Next
	got, err := parseConfig(read("config.json"))
	if err != nil || got != want {
		t.Fatal("cutover changed other settings", err)
	}
	// Crash between publishing the new config and removing the request.
	if err := saveRenewal(filepath.Join(dir, "renewal.json"), req); err != nil {
		t.Fatal(err)
	}
	if err := run(); err != nil || checked != 5 {
		t.Fatal("did not reverify after interrupted cleanup", err)
	}
	if _, err := os.Lstat(filepath.Join(dir, "renewal.json")); !os.IsNotExist(err) {
		t.Fatal("staged file left behind")
	}
}

func TestRenewalGuards(t *testing.T) {
	cfg, dir, key := renewalFixture(t)
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	never := func(context.Context, Config, ed25519.PrivateKey) error {
		t.Fatal("unexpected network request")
		return nil
	}
	if _, err := renew(t.Context(), dir, other, never); err == nil {
		t.Fatal("accepted key mismatch")
	}
	if _, err := renew(t.Context(), dir, key, never); err != nil {
		t.Fatal(err)
	}
	changed := cfg
	changed.Generation = "v3"
	path := filepath.Join(dir, "config.json")
	if err := saveRenewal(path, changed); err != nil {
		t.Fatal(err)
	}
	if _, err := renew(t.Context(), dir, key, never); err == nil {
		t.Fatal("used stale generation")
	}
	if err := saveRenewal(path, cfg); err != nil {
		t.Fatal(err)
	}
	_, err = renew(t.Context(), dir, key, func(context.Context, Config, ed25519.PrivateKey) error {
		return saveRenewal(path, changed)
	})
	b, readErr := os.ReadFile(path)
	got, parseErr := parseConfig(b)
	if err == nil || readErr != nil || parseErr != nil || got != changed {
		t.Fatal("concurrent re-enrollment overwritten")
	}
}
