package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func privateWakeDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestConcurrentSSHOneWake(t *testing.T) {
	const n = 4
	var starts, prompts, initial atomic.Int32
	all := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	cli := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/me/status":
			if starts.Load() == 0 {
				fmt.Fprint(w, `{"power":"stopped"}`)
			} else {
				fmt.Fprint(w, ready)
			}
		case "/v1/me/open":
			starts.Add(1)
			fmt.Fprint(w, ready)
		case "/v1/me/ssh":
			if starts.Load() == 0 {
				if initial.Add(1) == n {
					close(all)
				}
				select {
				case <-ctx.Done():
				case <-all:
				}
				w.WriteHeader(409)
				return
			}
			conn, buf, err := http.NewResponseController(w).Hijack()
			if err != nil {
				t.Error(err)
				return
			}
			defer conn.Close()
			conn.SetDeadline(time.Now().Add(2 * time.Second))
			io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ssh\r\n\r\nSSH-2.0-TEST\r\n")
			data := make([]byte, 5)
			if _, err := io.ReadFull(buf.Reader, data); err != nil || string(data) != "hello" {
				t.Error(err, string(data))
			}
		default:
			t.Error(r.URL.Path)
			w.WriteHeader(403)
		}
	})
	dir := privateWakeDir(t)
	results := make(chan error, n)
	for range n {
		go func() {
			var out bytes.Buffer
			err := cli.proxyWithWake(ctx, dir, strings.NewReader("hello"), &out, "ask", func() error { prompts.Add(1); return nil })
			if err == nil && out.String() != "SSH-2.0-TEST\r\n" {
				err = fmt.Errorf("bad SSH stream: %q", out.String())
			}
			results <- err
		}()
	}
	for range n {
		if err := <-results; err != nil {
			t.Error(err)
		}
	}
	if starts.Load() != 1 || prompts.Load() != 1 {
		t.Errorf("starts %d prompts %d", starts.Load(), prompts.Load())
	}
}

func TestSSHRefusalBeforeUpgrade(t *testing.T) {
	for _, tc := range []struct {
		name, mode, state string
		code, requests    int
		prompt            bool
	}{
		{"never", "never", "", 409, 1, false},
		{"declined", "ask", `{"power":"stopped"}`, 409, 2, true},
		{"unexpected mode", "invalid", `{"power":"stopped"}`, 409, 2, false},
		{"denied", "always", "", 403, 1, false},
		{"unavailable", "always", "", 503, 1, false},
		{"draining", "always", `{"power":"running","guest":{"state":"draining"}}`, 409, 2, false},
		{"stopping", "always", `{"power":"stopping"}`, 409, 2, false},
		{"busy after retry", "always", ready, 409, 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var requests atomic.Int32
			cli := testClient(t, func(w http.ResponseWriter, r *http.Request) {
				requests.Add(1)
				switch r.URL.Path {
				case "/v1/me/ssh":
					w.WriteHeader(tc.code)
				case "/v1/me/status":
					fmt.Fprint(w, tc.state)
				default:
					t.Error(r.URL.Path)
					w.WriteHeader(403)
				}
			})
			in := strings.NewReader("untouched")
			var out bytes.Buffer
			prompted := false
			err := cli.proxyWithWake(t.Context(), privateWakeDir(t), in, &out, tc.mode, func() error { prompted = true; return errors.New("decline") })
			if err == nil || out.Len() != 0 || in.Len() != 9 || prompted != tc.prompt || int(requests.Load()) != tc.requests {
				t.Fatalf("err=%v requests=%d prompted=%v", err, requests.Load(), prompted)
			}
		})
	}
}

func TestSSHLocalPreferences(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := preferencesPath()
	if err != nil {
		t.Fatal(err)
	}
	run := func(key, value string) error {
		return Launch(t.Context(), []string{"config", "set", key, value}, "", nil)
	}
	if err := run("ssh.auto_wake", "never"); err != nil {
		t.Fatal(err)
	}
	p, err := loadPreferences(path)
	if err != nil || p.Hibernation != nil || p.SSH == nil || p.SSH.AutoWake != "never" {
		t.Fatal(p, err)
	}
	if err := run("idle-timeout", "45m"); err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"always", "never", "ask"} {
		if err := run("ssh.auto_wake", v); err != nil {
			t.Fatal(err)
		}
	}
	for _, v := range []string{"", "yes", "45m", "NEVER"} {
		if err := run("ssh.auto_wake", v); err == nil {
			t.Errorf("accepted %q", v)
		}
	}
	p, err = loadPreferences(path)
	if err != nil || p.Hibernation == nil || p.Hibernation.IdleTimeout != "45m" || p.SSH == nil || p.SSH.AutoWake != "ask" {
		t.Fatal(p, err)
	}
}

func TestShortProfilePins(t *testing.T) {
	if _, err := os.Stat("/usr/bin/ssh"); os.IsNotExist(err) {
		t.Skip("no OpenSSH")
	}
	c := sampleConfig(t)
	dir := privateWakeDir(t)
	if err := profile(c, dir, filepath.Join(dir, "miso")); err != nil {
		t.Fatal(err)
	}
	if err := shortProfile(c, dir); err != nil {
		t.Fatal(err)
	}
	if err := compareSSHProfile(c, dir, filepath.Join(dir, "ssh-config"), "miso"); err != nil {
		t.Fatal(err)
	}
}

func TestAliasOptIn(t *testing.T) {
	home := privateWakeDir(t)
	dir := filepath.Join(home, identityDir)
	path := filepath.Join(home, ".ssh", "config")
	offerAlias(dir, strings.NewReader("no\n"), io.Discard)
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	offerAlias(dir, strings.NewReader("yes\n"), io.Discard)
	if data, err := os.ReadFile(path); err != nil || string(data) != "Include ~/"+identityDir+"/ssh-config\n" {
		t.Fatal(err, string(data))
	}
	const prior = "Host miso\n  HostName other.invalid\n"
	if err := os.WriteFile(path, []byte(prior), 0600); err != nil {
		t.Fatal(err)
	}
	answer := strings.NewReader("yes\n")
	offerAlias(dir, answer, io.Discard)
	if data, err := os.ReadFile(path); err != nil || string(data) != prior || answer.Len() != 4 {
		t.Fatal(err, string(data))
	}
}
