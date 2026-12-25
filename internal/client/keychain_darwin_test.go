package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
)

// Explicit opt-in. Only touch a unique, previously absent test account.
func TestDisposableKeychain(t *testing.T) {
	if os.Getenv("MISO_TEST_KEYCHAIN") != "1" {
		t.Skip("macOS Keychain test disabled")
	}
	c, _, key := renewalFixture(t)
	c.Slot = fmt.Sprintf("test-%x", key.Public().(ed25519.PublicKey)[:8])
	account, err := c.account()
	if err != nil {
		t.Fatal(err)
	}
	command := func(op string) error {
		return exec.Command("/usr/bin/security", op+"-generic-password", "-a", account, "-s", service).Run()
	}
	absent := func() bool {
		err, ok := command("find").(*exec.ExitError)
		return ok && err.ExitCode() == 44
	}
	if !absent() {
		t.Fatal("cannot establish a fresh test account")
	}
	defer func() {
		if err := command("delete"); err != nil || !absent() {
			t.Errorf("check cleanup of %s: %v", account, err)
		}
	}()
	install := func(k ed25519.PrivateKey) error {
		var err error
		c.ClientCert, err = deviceCertificate(k, time.Now())
		if err != nil {
			t.Fatal(err)
		}
		return c.installKey(t.Context(), bytes.NewBufferString(base64.StdEncoding.EncodeToString(k.Seed())))
	}
	if err := install(key); err != nil {
		t.Fatal(err)
	}
	if err := install(key); err != nil {
		t.Fatal("idempotent install", err)
	}
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if install(other) == nil {
		t.Fatal("replaced a working account")
	}
	if got, err := c.keychainKey(t.Context()); err != nil || !key.Equal(got) {
		t.Fatal("original key lost")
	}
}
