package controller

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/probelabs/miso/internal/deployment"
	"github.com/probelabs/miso/internal/guest"
)

const dummyConfig = `{"endpoint":"https://ingestion.eu.bronto.io/v1/logs","headers":{"x-bronto-api-key":"unit-secret","x-bronto-dataset":"test","x-bronto-collection":"dev"},"root_throughput_mib_s":{"slot1":250}}`

func TestOTLPConfiguration(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "otlp.json")
	uid := uint32(os.Getuid())
	write := func(body string) {
		t.Helper()
		if err := os.WriteFile(path, []byte(body), 0640); err != nil {
			t.Fatal(err)
		}
	}
	write(dummyConfig)
	if c, ok := readOTLP(path, "slot1", uid); !ok || c.StorageGiB["slot1"] != 300 {
		t.Fatal("valid file rejected")
	}
	if _, ok := readOTLP(path, "slot2", uid); ok {
		t.Fatal("missing disk throughput accepted")
	}
	if _, ok := readOTLP(path, "slot1", uid+1); ok {
		t.Fatal("wrong file owner accepted")
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, ok := readOTLP(path+".link", "slot1", uid); ok {
		t.Fatal("symlink accepted")
	}
	write(strings.NewReplacer("unit-secret", "rotated", "ingestion.eu.", "ingestion.us.").Replace(dummyConfig))
	if c, ok := readOTLP(path, "slot1", uid); !ok || c.Headers["x-bronto-api-key"] != "rotated" {
		t.Fatal("rotation failed")
	}
	for _, pair := range [][2]string{
		{"https:", "http:"}, {"ingestion.eu.", "proxy."}, {"ingestion.eu.", "user@ingestion.eu."},
		{"bronto.io", "bronto.io.evil.invalid"}, {"/v1/logs", "/v1/logs?param=bad"},
		{"x-bronto-api-key", "Authorization"}, {"x-bronto-dataset", "Host"},
		{"x-bronto-dataset", "X-Bronto-Api-Key"}, {"unit-secret", ""}, {"unit-secret", `a\nb`}, {"250", "251"},
	} {
		write(strings.ReplaceAll(dummyConfig, pair[0], pair[1]))
		if _, ok := readOTLP(path, "slot1", uid); ok {
			t.Errorf("invalid setting accepted for %s", pair[0])
		}
	}
	write(dummyConfig)
	if err := os.Chmod(path, 0644); err != nil {
		t.Fatal(err)
	}
	if _, ok := readOTLP(path, "slot1", uid); ok {
		t.Fatal("world readable file accepted")
	}
}

func decodeBatch(t *testing.T, raw []byte) []map[string]any {
	t.Helper()
	var payload struct {
		ResourceLogs []struct {
			ScopeLogs []struct {
				LogRecords []struct {
					TimeUnixNano string
					Body         struct{ StringValue string }
					Attributes   []struct {
						Key   string
						Value map[string]any
					}
				}
			}
		}
	}
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(deployment.OTLPService)) {
		t.Fatal("missing resource")
	}
	var rows []map[string]any
	for _, r := range payload.ResourceLogs[0].ScopeLogs[0].LogRecords {
		a := map[string]any{}
		for _, f := range r.Attributes {
			if _, exists := a[f.Key]; exists {
				t.Fatal("duplicate attribute", f.Key)
			}
			if len(f.Value) != 1 {
				t.Fatal("invalid AnyValue")
			}
			for _, v := range f.Value {
				a[f.Key] = v
			}
		}
		if r.TimeUnixNano == "" || a["event_name"] != r.Body.StringValue {
			t.Fatal("invalid timestamp or body")
		}
		rows = append(rows, a)
	}
	return rows
}

func TestOTLPSampleAndEvents(t *testing.T) {
	m := machine{Seat: Seat{Slot: "slot1", Size: "standard", Login: "forbidden"}, events: make(chan point, 3)}
	m.event("ResumeSeconds", 17.4)
	m.event("ResumeSeconds", 22)
	m.event("HibernateSuccess", 1)
	r := result{Power: "running", Request: "forbidden", Guest: guest.Status{State: "ready", Sessions: 2, Jobs: 3, Auto: true,
		CPU: 12.5, Memory: 20, Disk: 13, Reason: "memory_pressure", Resume: "warm", Nonce: "forbidden", Generation: "forbidden"}}
	data := m.measurements(r)
	if len(data) != 9 || len(m.events) != 0 {
		t.Fatal("CloudWatch queue changed")
	}
	now := time.Unix(1800000001, 0)
	raw, err := otlpBatch(m.Slot, m.Size, 250, 500, r, data, now)
	if err != nil || bytes.Contains(raw, []byte("forbidden")) {
		t.Fatal("unexpected secret or invalid sample")
	}
	rows := decodeBatch(t, raw)
	if len(rows) != 4 || rows[1]["value"] != 17.4 || rows[2]["value"] != 22.0 || rows[3]["metric"] != "HibernateSuccess" {
		t.Fatal("missing lifecycle events")
	}
	for key, expected := range map[string]any{"sample_id": "slot1/1800000000", "minute_utc": 1800000000.0, "running": 1.0, "sessions": 2.0, "jobs": 3.0, "cpu_percent": 12.5, "memory_percent": 20.0, "data_disk_percent": 13.0, "awake_reason_code": 14.0, "auto": 1.0, "profile": "standard", "root_throughput_mib_s": 250.0} {
		if rows[0][key] != expected {
			t.Error(key, rows[0][key])
		}
	}
	r.Guest.Reason, r.Guest.Resume, r.Guest.State = "forbidden", "forbidden", "forbidden"
	raw, err = otlpBatch(m.Slot, m.Size, 250, 500, r, append(data, sample{MetricName: "forbidden"}), now)
	if err != nil || bytes.Contains(raw, []byte("forbidden")) {
		t.Fatal("free-form values escaped allowlist")
	}
}

func TestOTLPDiskLayouts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "telemetry")
	for _, tc := range []struct {
		storage string
		valid   bool
	}{{`{"slot1":500}`, true}, {`{"slot1":300}`, true}, {`{"slot2":500}`, false}, {`{"slot1":128}`, false}} {
		if err := os.WriteFile(path, []byte(dummyConfig[:len(dummyConfig)-1]+`,"storage_gib":`+tc.storage+"}"), 0600); err != nil {
			t.Fatal(err)
		}
		c, ok := readOTLP(path, "slot1", uint32(os.Getuid()))
		if ok != tc.valid {
			t.Fatal(tc.storage)
		}
		if ok {
			raw, err := otlpBatch("slot1", "standard", 125, c.StorageGiB["slot1"], result{Power: "stopped"}, []sample{{MetricName: "Running"}}, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			a := decodeBatch(t, raw)[0]
			if math.Abs(a["storage_usd"].(float64)*43800-float64(c.StorageGiB["slot1"])*0.08) > 1e-8 {
				t.Fatal(a)
			}
		}
	}
}

func TestOTLPBilling(t *testing.T) {
	m := machine{}
	for _, power := range []string{"running", "stopping", "stopped", "pending", ""} {
		r := result{Power: power, sleepRequested: true}
		raw, err := otlpBatch("slot1", "standard", 250, 500, r, m.measurements(r), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		a := decodeBatch(t, raw)[0]
		if power == "" || power == "pending" {
			for _, k := range []string{"observed_hours", "cost_usd", "running_hours", "savings_usd"} {
				if _, ok := a[k]; ok {
					t.Error("ambiguous power was priced", power, k)
				}
			}
			continue
		}
		cost, save := .3456/60, 0.0
		if power == "stopped" {
			cost, save = save, cost
			if a["hibernated"] != 1.0 {
				t.Error("missing provisional sleep")
			}
		}
		for k, want := range map[string]float64{"cost_usd": cost + 45.0/43800, "compute_usd": cost, "savings_usd": save, "storage_usd": 45.0 / 43800, "observed_hours": 1.0 / 60} {
			if math.Abs(a[k].(float64)-want) > 1e-12 {
				t.Error(k, a[k])
			}
		}
	}
}

func TestOTLPSinglePost(t *testing.T) {
	var count atomic.Int32
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		count.Add(1)
		if r.Method != "POST" || r.Header.Get("Authorization") != "" || r.Header.Get("X-Bronto-Api-Key") != "unit-secret" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("invalid HTTP request")
		}
		switch r.URL.Path {
		case "/ok":
			io.WriteString(w, `{"partialSuccess":{"rejectedLogRecords":"0"}}`)
		case "/redirect":
			http.Redirect(w, r, "/ok", 307)
		case "/partial":
			io.WriteString(w, `{"partialSuccess":{"rejectedLogRecords":"1"}}`)
		case "/busy":
			w.WriteHeader(429)
		case "/bad":
			io.WriteString(w, "not OTLP")
		}
	}))
	defer receiver.Close()
	for _, path := range []string{"/ok", "/redirect", "/partial", "/busy", "/bad"} {
		cfg := otlpConfig{Endpoint: receiver.URL + path, Headers: map[string]string{"x-bronto-api-key": "unit-secret"}}
		if sendOTLP(context.Background(), receiver.Client().Transport, cfg, []byte("{}")) != (path == "/ok") {
			t.Error(path)
		}
	}
	if count.Load() != 5 {
		t.Error("unexpected retry or redirect")
	}
}

func TestOTLPFailsClosedWithoutLeaking(t *testing.T) {
	previous := slog.Default()
	defer slog.SetDefault(previous)
	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Setenv(deployment.OTLPEnv, "")
	exportOTLP(context.Background(), "slot1", "standard", result{}, nil, time.Now())
	if logs.Len() != 0 {
		t.Error("disabled exporter logged an error")
	}
	t.Setenv(deployment.OTLPEnv, "unit-secret")
	exportOTLP(context.Background(), "slot1", "standard", result{}, nil, time.Now())
	if logs.Len() == 0 || strings.Contains(logs.String(), "unit-secret") {
		t.Error("invalid config log")
	}
}

func TestOTLPResizeOnlyReportsValidatedRequest(t *testing.T) {
	now := time.Unix(1800000001, 0)
	past := now.Add(-91 * time.Second)
	for _, tc := range []struct {
		size string
		at   time.Time
		want bool
	}{
		{"large", past, true}, {"standard", past, false}, {"", past, false}, {"private-owner", past, false},
		{"memory", now.Add(2 * time.Minute), false}, {"memory", time.Time{}, false},
	} {
		raw, err := otlpBatch("slot1", "standard", 250, 500, result{Power: "stopped", RequestedSize: tc.size, RequestedAt: tc.at, Request: "private-owner"}, nil, now)
		if err != nil || bytes.Contains(raw, []byte("private-owner")) {
			t.Fatal("invalid or sensitive payload")
		}
		row := decodeBatch(t, raw)[0]
		profile, hasProfile := row["requested_profile"]
		age, hasAge := row["resize_age_minutes"]
		if row["profile"] != "standard" || hasProfile != tc.want || hasAge != tc.want || (tc.want && (profile != "large" || age != 1.0)) {
			t.Errorf("request %q, %v: %v", tc.size, tc.at, row)
		}
	}
}
