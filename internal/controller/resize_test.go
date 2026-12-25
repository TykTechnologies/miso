package controller

import (
	"encoding/json"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/TykTechnologies/miso/internal/deployment"
)

const requestLarge = `{"generation":"g1","size":"large"}`

func TestResizeRestartAndRetry(t *testing.T) {
	s, m, cloud, conn, peer := fixture(t)
	cloud.power = "stopped"
	invoke := func(op, body, size string) result {
		t.Helper()
		w := post(s, conn, op, body)
		var r result
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &r) != nil || r.Size != "standard" ||
			r.RequestedSize != size || r.RequestedAt.IsZero() != (size == "") {
			t.Fatalf("%s: %d %s", op, w.Code, w.Body)
		}
		for _, private := range []string{m.Owner, m.Instance, `"slot"`, `"current_size"`} {
			if strings.Contains(w.Body.String(), private) {
				t.Fatalf("leaked assignment in %s", w.Body)
			}
		}
		if size == "" && strings.Contains(w.Body.String(), `"requested_`) {
			t.Fatalf("expected pending fields to be absent: %s", w.Body)
		}
		return r
	}
	invoke("status", current, "")
	first := invoke("resize", requestLarge, "large")
	if first.Request != "recorded for operator review" || first.RequestedAt.Location() != time.UTC {
		t.Fatal("invalid resize receipt", first)
	}
	before, err := os.Stat(m.resizePath(s.dir))
	if err != nil || before.Mode().Perm() != 0600 {
		t.Fatal("missing or non-private request", err)
	}
	reassigned := m.Seat
	reassigned.Owner = "other"
	other, _ := restart(t, s, reassigned)
	if w := post(other, conn, "status", current); w.Code != 200 || strings.Contains(w.Body.String(), `"requested_`) {
		t.Fatal("reassigned seat received previous owner's request")
	}
	s, m = restart(t, s, m.Seat)
	if r := invoke("status", current, "large"); r.Request != "" || r.RequestedAt != first.RequestedAt {
		t.Fatal("lost pending request across restart", r)
	}
	if retry := invoke("resize", requestLarge, "large"); retry.RequestedAt != first.RequestedAt {
		t.Fatal("retry reset request age")
	}
	after, err := os.Stat(m.resizePath(s.dir))
	if err != nil || !os.SameFile(before, after) {
		t.Fatal("retry rewrote the original request", err)
	}
	r, err := s.act(t.Context(), m, "check", request{})
	if err != nil || r.RequestedSize != "large" || r.RequestedAt != first.RequestedAt {
		t.Fatal("missing pending request in sample", err)
	}
	peer.UserProfile.LoginName = "other@" + deployment.Domain
	denied := post(s, conn, "status", current)
	if denied.Code != 403 || strings.Contains(denied.Body.String(), "large") {
		t.Fatal("denied caller received pending request")
	}
	peer.UserProfile.LoginName = m.Login
	invoke("resize", `{"generation":"g1","size":"memory"}`, "memory")
	invoke("resize", `{"generation":"g1","size":"standard"}`, "")
	s, m = restart(t, s, m.Seat)
	invoke("status", current, "")
	if cloud.starts != 0 {
		t.Fatal("resize or status woke stopped machine")
	}
}

func TestResizeIgnoresStaleOrInvalidRecord(t *testing.T) {
	s, m, _, conn, _ := fixture(t)
	if w := post(s, conn, "resize", requestLarge); w.Code != 200 {
		t.Fatal(w.Code)
	}
	path := m.resizePath(s.dir)
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	changed := func(edit func(*resizeRecord)) string {
		var r resizeRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			t.Fatal(err)
		}
		edit(&r)
		b, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	for name, data := range map[string]string{
		"legacy":               "large\n",
		"truncated":            string(raw[:len(raw)/2]),
		"trailing":             string(raw) + "{}",
		"oversize":             string(raw) + strings.Repeat(" ", 1024),
		"owner":                changed(func(r *resizeRecord) { r.Owner = "other" }),
		"instance":             changed(func(r *resizeRecord) { r.Instance = "i-00000000000000002" }),
		"slot":                 changed(func(r *resizeRecord) { r.Slot = "p2" }),
		"generation":           changed(func(r *resizeRecord) { r.Generation = "g2" }),
		"current size changed": changed(func(r *resizeRecord) { r.CurrentSize = "memory" }),
		"fulfilled":            changed(func(r *resizeRecord) { r.RequestedSize = m.Size }),
		"unknown size":         changed(func(r *resizeRecord) { r.RequestedSize = "metal" }),
		"zero":                 changed(func(r *resizeRecord) { r.RequestedAt = time.Time{} }),
		"future":               changed(func(r *resizeRecord) { r.RequestedAt = time.Now().UTC().Add(time.Hour) }),
	} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(data), 0600); err != nil {
				t.Fatal(err)
			}
			for _, op := range []string{"status", "open"} {
				w := post(s, conn, op, current)
				if w.Code != 200 || strings.Contains(w.Body.String(), `"requested_`) {
					t.Fatalf("%s: %d %s", op, w.Code, w.Body)
				}
			}
		})
	}
	if w := post(s, conn, "resize", requestLarge); w.Code != 200 || m.pendingResize(s.dir).RequestedSize != "large" {
		t.Fatal("explicit request did not replace stale state")
	}
	if err := os.Rename(path, path+".saved"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path+".saved", path); err != nil {
		t.Fatal(err)
	}
	if m.pendingResize(s.dir).RequestedSize != "" {
		t.Fatal("read symlinked request")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	if w := post(s, conn, "status", current); w.Code != 200 || strings.Contains(w.Body.String(), `"requested_`) {
		t.Fatal("pipe blocked status")
	}
}

func TestRetryAfterShortClockCorrection(t *testing.T) {
	s, m, _, _, _ := fixture(t)
	r, err := s.requestChange(m, "large")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	r.RequestedAt = now.Add(30 * time.Second)
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(m.resizePath(s.dir), data, 0600); err != nil {
		t.Fatal(err)
	}
	same, err := s.requestChange(m, "large")
	if err != nil || same.RequestedAt != r.RequestedAt {
		t.Fatal("retry lost timestamp", err)
	}
	raw, err := otlpBatch(m.Slot, m.Size, 250, result{RequestedSize: same.RequestedSize, RequestedAt: same.RequestedAt}, nil, now)
	if err != nil || decodeBatch(t, raw)[0]["resize_age_minutes"] != 0.0 {
		t.Fatal("negative or missing age")
	}
}
