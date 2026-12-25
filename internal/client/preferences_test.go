package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TykTechnologies/miso/internal/policy"
)

const scheduleYAML = `editor: orca
hibernation:
  idle_timeout: 1h # keep this note
  working_hours:
    timezone: Europe/London
    days: [mon, tue, wed, thu, fri]
    start: "09:00"
    end: "18:00"
    idle_timeout: 2h
  outside_working_hours:
    idle_timeout: 20m
`

func TestLocalPreferences(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	path, err := preferencesPath()
	if err != nil {
		t.Fatal(err)
	}
	p, err := loadPreferences(path)
	if err != nil || p.Hibernation != nil {
		t.Fatal(p, err)
	}
	run := func(args string) error { return Launch(t.Context(), strings.Fields("config "+args), "") }
	if err = run("sync"); err == nil || !strings.Contains(err.Error(), "no hibernation") {
		t.Fatalf("expected local refusal, got %v", err)
	}
	if err = run("set idle-timeout 45m"); err != nil {
		t.Fatal(err)
	}
	if err = securePath(path, false); err != nil {
		t.Fatal(err)
	}
	p, err = loadPreferences(path)
	if err != nil || p.Hibernation == nil || p.Hibernation.IdleTimeout != "45m" {
		t.Fatal(p, err)
	}
	if err = os.WriteFile(path, []byte(scheduleYAML), 0600); err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{"set hibernation.idle_timeout 90m", "show", "validate"} {
		if err = run(args); err != nil {
			t.Fatal(args, err)
		}
	}
	p, err = loadPreferences(path)
	if err != nil || p.Editor != "orca" || p.Hibernation == nil || p.Hibernation.IdleTimeout != "90m" || p.Hibernation.WorkingHours == nil || p.Hibernation.WorkingHours.Start != "09:00" || p.Hibernation.OutsideWorkingHours == nil || p.Hibernation.OutsideWorkingHours.IdleTimeout != "20m" {
		t.Fatal(p, err)
	}
	before, err := os.ReadFile(path)
	if err != nil || !bytes.Contains(before, []byte("keep this note")) {
		t.Fatal(err, string(before))
	}
	editor := filepath.Join(t.TempDir(), "test editor")
	t.Setenv("VISUAL", editor)
	if err = os.WriteFile(editor, []byte("#!/bin/sh\nprintf 'hibernation:' > \"$1\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	for _, args := range []string{"edit", "set idle-timeout 14m", "set idle-timeout 4h1s", "set grace 1m", "set idle-timeout 30m extra", "validate extra", "sync extra", "show --publish"} {
		if err = run(args); err == nil {
			t.Fatal(args)
		}
	}
	after, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatal("invalid update damaged config", err)
	}
	if err = os.WriteFile(editor, []byte("#!/bin/sh\nprintf 'hibernation: {}\\n' > \"$1\"\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err = run("edit"); err != nil {
		t.Fatal(err)
	}
	p, err = loadPreferences(path)
	if err != nil || p.Hibernation == nil || *p.Hibernation != (policy.Preferences{}) {
		t.Fatal(p, err)
	}
}

func TestPreferenceInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.yaml")
	for _, bad := range []string{"", "---", "{}", "hibernation:", "editor: bash", "hibernation: {idle_timeout: ''}", "hibernation: {idle_timeout: null}", "hibernation: {idle_timeout: 30}", "hibernation: {idle_timeout: 1h, idle_timeout: 2h}", "hibernation: {grace_period: 5m}", "hibernation: &x {}", "hibernation: {<<: {idle_timeout: 1h}}", scheduleYAML + "---\neditor: ssh\n", scheduleYAML + "credentials: 1", scheduleYAML + strings.Repeat(" ", maxYAML)} {
		if err := os.WriteFile(path, []byte(bad), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadPreferences(path); err == nil {
			t.Fatal("accepted invalid config", bad[:min(len(bad), 128)])
		}
	}
	if err := os.WriteFile(path, []byte("editor: vscode"), 0600); err != nil {
		t.Fatal(err)
	}
	p, err := loadPreferences(path)
	if err != nil || p.Hibernation != nil || p.Editor != "vscode" {
		t.Fatal(p, err)
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPreferences(path + ".link"); err == nil {
		t.Fatal("accepted symlink")
	}
	if err := os.Chmod(path, 0666); err != nil {
		t.Fatal(err)
	}
	if _, err := loadPreferences(path); err == nil {
		t.Fatal("accepted writable preferences")
	}
}

func TestSyncBeforeOpen(t *testing.T) {
	p := &policy.Preferences{IdleTimeout: "1h"}
	var calls atomic.Int32
	cli := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		i := calls.Add(1)
		if i == 1 && r.URL.Path == "/v1/me/preferences" {
			e := policy.Defaults().Resolve(*p, time.Now())
			json.NewEncoder(w).Encode(Response{Policy: &e})
		} else if i == 2 && r.URL.Path == "/v1/me/open" {
			w.WriteHeader(202)
			fmt.Fprint(w, `{"power":"pending"}`)
		} else if i == 3 && r.URL.Path == "/v1/me/open" {
			fmt.Fprint(w, ready)
		} else {
			t.Error(i, r.URL.Path)
			w.WriteHeader(403)
		}
	})
	if _, err := cli.openWithPreferences(t.Context(), p); err != nil || calls.Load() != 3 {
		t.Fatal(err, calls.Load())
	}
	for _, code := range []int{200, 400, 404, 422, 503} {
		cli = testClient(t, func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/v1/me/preferences" {
				t.Error("premature wake")
				w.WriteHeader(403)
				return
			}
			w.WriteHeader(code)
			fmt.Fprint(w, "{}")
		})
		_, err := cli.openWithPreferences(t.Context(), p)
		if err == nil || ((code == 404 || code == 200) && !errors.Is(err, errPolicyUnsupported)) {
			t.Fatal(code, err)
		}
	}
}
