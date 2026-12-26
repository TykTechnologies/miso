package controller

import (
	"context"
	"crypto/sha256"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/probelabs/miso/internal/deployment"
)

// Keep publishing out of the request critical section and use bounded numeric fields.
type sample struct {
	MetricName string
	Value      float64
	Dimensions []dimension
}
type dimension struct{ Name, Value string }
type point struct {
	name  string
	value float64
}

// A marker is evidence of an acknowledged sleep request, never authority to
// change power. Include assignment and physical instance in the binding.
func (m *machine) sleepMarker(dir string) string {
	key := sha256.Sum256([]byte(m.Slot + "/" + m.Owner + "/" + m.Generation + "/" + m.Instance))
	return filepath.Join(dir, fmt.Sprintf("sleep-%x", key))
}

func (m *machine) trackSleep(dir string, pending bool) {
	m.sleepRequested = pending
	path := m.sleepMarker(dir)
	var err error
	if pending {
		m.requested, m.wakeStarted = time.Time{}, time.Time{}
		// The empty file's existence is the entire record.
		var f *os.File
		f, err = os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err == nil {
			err = f.Close()
		}
	} else {
		err = os.Remove(path)
	}
	if err != nil {
		slog.Warn("sleep telemetry marker unavailable", "slot", m.Slot)
	}
}

// The client stops polling open after nine minutes. A later login must
// not turn that abandoned wake into a successful latency measurement.
func (m *machine) expireWake() {
	if !m.wakeStarted.IsZero() && time.Since(m.wakeStarted) >= 9*time.Minute {
		m.requested, m.wakeStarted = time.Time{}, time.Time{}
	}
}

func (m *machine) event(name string, v float64) {
	select {
	case m.events <- point{name, v}:
	default:
		slog.Warn("metrics queue full", "slot", m.Slot)
	}
}

var awakeReasons = map[string]int{"idle": 1, "grace": 2, "eligible": 3, "hold": 4, "ssh": 5, "job": 6, "attach": 7, "wake_grace": 8, "user_process": 9, "container": 10, "cpu_busy": 11, "committed": 12, "memory_pressure": 14, "swap_low": 15}

func (m *machine) measurements(r result) []sample {
	var data []sample
	add := func(name string, v float64) { data = append(data, sample{name, v, []dimension{{"Slot", m.Slot}}}) }
	for len(m.events) > 0 {
		p := <-m.events
		add(p.name, p.value)
	}
	switch r.Power {
	case "running", "stopping":
		add("Running", 1)
		add("Hibernated", 0)
	case "stopped":
		add("Running", 0)
		// EC2 reports stopped after both shutdown and hibernation. This is
		// provisional; successful restoration is recorded only after resume.
		if r.sleepRequested {
			add("Hibernated", 1)
		}
	}
	st := r.Guest
	if st.State != "" {
		add("GuestReachable", 1)
		code, ok := awakeReasons[st.Reason]
		if !ok {
			code = 13
		}
		add("AwakeReason", float64(code))
		if st.State == "ready" {
			add("MemoryPercent", st.Memory)
			add("DataDiskPercent", st.Disk)
		}
	} else if r.Power == "running" {
		add("GuestReachable", 0)
		add("AwakeReason", 0)
	}
	return data
}

type metricSink interface {
	PutMetricData(context.Context, *cloudwatch.PutMetricDataInput, ...func(*cloudwatch.Options)) (*cloudwatch.PutMetricDataOutput, error)
}

func (m *machine) publish(ctx context.Context, r result, scheduled time.Time, cw metricSink) {
	if scheduled.IsZero() {
		// Startup health checks must neither bill this minute twice nor drain
		// queued events before the first scheduled publication.
		return
	}
	data := m.measurements(r)
	// CloudWatch runs first. The optional second sink uses the same immutable
	// batch even when CloudWatch fails. No network work occurs under the seat gate.
	defer exportOTLP(ctx, m.Slot, m.Size, r, data, scheduled)
	if len(data) == 0 || cw == nil {
		return
	}
	batch := make([]types.MetricDatum, 0, len(data))
	for _, sample := range data {
		datum := types.MetricDatum{MetricName: aws.String(sample.MetricName), Value: aws.Float64(sample.Value)}
		for _, d := range sample.Dimensions {
			datum.Dimensions = append(datum.Dimensions, types.Dimension{Name: aws.String(d.Name), Value: aws.String(d.Value)})
		}
		batch = append(batch, datum)
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	if _, err := cw.PutMetricData(ctx, &cloudwatch.PutMetricDataInput{Namespace: aws.String(deployment.TagPrefix + "/Workstations"), MetricData: batch}); err != nil {
		slog.Warn("metrics unavailable", "slot", m.Slot, "points", strconv.Itoa(len(data)))
	}
}
