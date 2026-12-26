package controller

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"math"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/probelabs/miso/internal/deployment"
)

// Reload the operator's root-owned file each minute so credentials can rotate
// by atomic rename. No key, request URL, payload or upstream error is logged.
type otlpConfig struct {
	Endpoint   string            `json:"endpoint"`
	Headers    map[string]string `json:"headers"`
	Throughput map[string]int    `json:"root_throughput_mib_s"`
	StorageGiB map[string]int    `json:"storage_gib"`
}

func readOTLP(path, slot string, ownerUID uint32) (otlpConfig, bool) {
	var c otlpConfig
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return c, false
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return c, false
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode()&^0640 != 0 || info.Sys().(*syscall.Stat_t).Uid != ownerUID {
		return c, false
	}
	const limit = 16384
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit || json.Unmarshal(data, &c) != nil {
		return otlpConfig{}, false
	}
	// Configurations written before single-volume guests had 300 GiB per seat.
	if c.StorageGiB == nil {
		c.StorageGiB = map[string]int{slot: 300}
	}
	if !slices.Contains([]int{300, 500}, c.StorageGiB[slot]) || (c.Endpoint != "https://ingestion.eu.bronto.io/v1/logs" && c.Endpoint != "https://ingestion.us.bronto.io/v1/logs") ||
		!slices.Contains([]int{125, 250, 500}, c.Throughput[slot]) {
		return otlpConfig{}, false
	}
	seen := map[string]bool{}
	for k, v := range c.Headers {
		key := strings.ToLower(k)
		switch key {
		case "x-bronto-api-key", "x-bronto-dataset", "x-bronto-collection":
		default:
			return otlpConfig{}, false
		}
		if strings.TrimSpace(v) == "" || strings.ContainsAny(v, "\r\n") || seen[key] {
			return otlpConfig{}, false
		}
		seen[key] = true
	}
	return c, seen["x-bronto-api-key"]
}

// OTLP/HTTP JSON AnyValue. Numeric attributes remain numeric even for small
// fractions of a dollar. Never serialize Seat, Status or the config wholesale.
type fields []map[string]any

func (a *fields) str(key, value string) {
	*a = append(*a, map[string]any{"key": key, "value": map[string]string{"stringValue": value}})
}
func (a *fields) number(key string, value float64) {
	if value >= 0 && !math.IsInf(value, 0) {
		*a = append(*a, map[string]any{"key": key, "value": map[string]float64{"doubleValue": value}})
	}
}
func known(value string, options ...string) string {
	if slices.Contains(options, value) {
		return value
	}
	return "unknown"
}

func otlpBatch(slot, size string, throughput, storageGiB int, r result, data []sample, now time.Time) ([]byte, error) {
	stamp := strconv.FormatInt(now.UnixNano(), 10)
	minute := now.UTC().Truncate(time.Minute).Unix()
	record := func(kind string, a fields) map[string]any {
		a.str("slot", slot)
		a.str("profile", size)
		a.str("event_name", kind)
		a.number("minute_utc", float64(minute))
		return map[string]any{
			"timeUnixNano": stamp, "severityNumber": 9, "severityText": "INFO",
			"body": map[string]string{"stringValue": kind}, "attributes": a,
		}
	}
	var a fields
	a.str("sample_id", slot+"/"+strconv.FormatInt(minute, 10))
	a.str("power", known(r.Power, "pending", "running", "stopping", "stopped"))
	a.number("root_throughput_mib_s", float64(throughput))
	a.number("storage_gib", float64(storageGiB))
	// Keep costs based on the assigned profile. Only emit bounded fields from
	// a validated request, never the stored identity or a free-form message.
	if sizes[r.RequestedSize] != "" && r.RequestedSize != size && !r.RequestedAt.IsZero() && !r.RequestedAt.After(now.Add(resizeClockSkew)) {
		a.str("requested_profile", r.RequestedSize)
		a.number("resize_age_minutes", math.Floor(max(0, now.Sub(r.RequestedAt).Minutes())))
	}
	if r.Policy != nil {
		idle, grace := r.Policy.Seconds()
		a.number("idle_timeout_seconds", float64(idle))
		a.number("grace_seconds", float64(grace))
	}
	st := r.Guest
	if st.State != "" {
		a.str("guest_state", known(st.State, "ready", "draining", "checking"))
		reason := st.Reason
		if _, ok := awakeReasons[reason]; !ok {
			reason = known(reason, "state_unavailable", "uncertain_stop", "cold_fallback", "stop_rejected", "data_unavailable", "ssh_unknown", "memory_unknown", "cpu_unknown", "process_unknown", "docker_unknown")
		}
		a.str("awake_reason", reason)
		a.str("resume", known(st.Resume, "warm", "cold"))
		auto := 0.0
		if st.Auto {
			auto = 1
		}
		a.number("auto", auto)
		a.number("jobs", float64(st.Jobs))
		if st.State == "ready" {
			a.number("idle_seconds", float64(st.IdleSeconds))
			a.number("sessions", float64(st.Sessions))
			a.number("cpu_percent", st.CPU)
		}
	}
	var events []map[string]any
	for _, p := range data {
		switch p.MetricName {
		case "Running":
			a.number("running", p.Value)
			// One minute per observed power state, matching the CloudWatch
			// dashboard's Ohio Linux compute and configured gp3 capacity.
			rate := map[string]float64{"standard": .3456, "memory": .5292, "large": .6912}[size]
			compute := rate * p.Value / 60
			storage := (float64(storageGiB)*.08 + float64(throughput-125)*.04) / (730 * 60)
			a.number("observed_hours", 1.0/60)
			a.number("running_hours", p.Value/60)
			a.number("compute_usd", compute)
			a.number("storage_usd", storage)
			a.number("cost_usd", compute+storage)
			a.number("savings_usd", (1-p.Value)*rate/60)
		case "Hibernated":
			a.number("hibernated", p.Value)
		case "GuestReachable":
			a.number("guest_reachable", p.Value)
		case "AwakeReason":
			a.number("awake_reason_code", p.Value)
		case "MemoryPercent":
			a.number("memory_percent", p.Value)
		case "DataDiskPercent":
			a.number("data_disk_percent", p.Value)
		case "HibernateSuccess", "HibernateFailure", "ColdFallback", "SSHReadySeconds", "ResumeSeconds":
			var event fields
			event.str("metric", p.MetricName)
			event.number("value", p.Value)
			events = append(events, record("workstation.event", event))
		}
	}
	return otlpRecords(append([]map[string]any{record("workstation.sample", a)}, events...))
}
func otlpRecords(records []map[string]any) ([]byte, error) {
	var resource fields
	resource.str("service.name", deployment.OTLPService)
	resource.str("cloud.region", deployment.Region)

	return json.Marshal(map[string]any{"resourceLogs": []any{map[string]any{
		"resource":  map[string]any{"attributes": resource},
		"scopeLogs": []any{map[string]any{"scope": map[string]string{"name": deployment.OTLPScope}, "logRecords": records}},
	}}})
}

var otlpHTTP = &http.Transport{
	TLSClientConfig:    &tls.Config{MinVersion: tls.VersionTLS12},
	DisableCompression: true, DisableKeepAlives: true, MaxResponseHeaderBytes: 8192,
}

// A single RoundTrip never follows redirects. Never retry an ambiguous POST
// because a duplicated sample inflates time and spend.
func sendOTLP(ctx context.Context, tr http.RoundTripper, c otlpConfig, payload []byte) bool {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Endpoint, bytes.NewReader(payload))
	if err != nil {
		return false
	}
	for k, v := range c.Headers {
		req.Header.Set(k, v)
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return false
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(raw) > 4096 {
		return false
	}
	if len(raw) == 0 {
		return true
	}
	var result struct {
		Partial struct {
			Rejected json.Number `json:"rejectedLogRecords"`
		} `json:"partialSuccess"`
	}
	return json.Unmarshal(raw, &result) == nil && (result.Partial.Rejected == "" || result.Partial.Rejected == "0")
}

func exportOTLP(ctx context.Context, slot, size string, r result, data []sample, now time.Time) {
	path := os.Getenv(deployment.OTLPEnv)
	if path == "" {
		return
	}
	c, ok := readOTLP(path, slot, 0)
	if !ok || !name.MatchString(slot) || sizes[size] == "" {
		slog.Warn("OTLP configuration unavailable")
		return
	}
	payload, err := otlpBatch(slot, size, c.Throughput[slot], c.StorageGiB[slot], r, data, now)
	if err != nil || !sendOTLP(ctx, otlpHTTP, c, payload) {
		slog.Warn("OTLP delivery unavailable", "slot", slot)
	}
}

// Enrollment events carry a stable, non-personal join key. No running or
// cost samples are generated here. A restart can admit the same generation.
func enrollmentBatch(slot, generation, outcome string, now time.Time) ([]byte, error) {
	var a fields
	a.str("event_name", "workstation.enrollment")
	a.str("slot", slot)
	a.str("generation", generation)
	a.str("outcome", outcome)
	a.str("event_id", slot+"/"+generation+"/"+outcome)
	record := map[string]any{"timeUnixNano": strconv.FormatInt(now.UnixNano(), 10), "severityNumber": 9, "severityText": "INFO", "body": map[string]string{"stringValue": "workstation.enrollment"}, "attributes": a}
	return otlpRecords([]map[string]any{record})
}

func (e *Enrollment) event(s claim, outcome string) {
	slog.Info("workstation enrollment", "slot", s.Slot, "generation", s.Generation, "outcome", outcome)
	path := os.Getenv(deployment.OTLPEnv)
	if path == "" {
		return
	}
	go func(slot, gen string) {
		c, ok := readOTLP(path, slot, 0)
		data, err := enrollmentBatch(slot, gen, outcome, time.Now())
		if !ok || err != nil || !sendOTLP(context.Background(), otlpHTTP, c, data) {
			slog.Warn("enrollment telemetry unavailable", "slot", slot)
		}
	}(s.Slot, s.Generation)
}
