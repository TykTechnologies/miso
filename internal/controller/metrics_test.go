package controller

import (
	"context"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	"github.com/probelabs/miso/internal/deployment"
)

type metricRecorder struct {
	batches []*cloudwatch.PutMetricDataInput
}

func (m *metricRecorder) PutMetricData(_ context.Context, in *cloudwatch.PutMetricDataInput, _ ...func(*cloudwatch.Options)) (*cloudwatch.PutMetricDataOutput, error) {
	m.batches = append(m.batches, in)
	return &cloudwatch.PutMetricDataOutput{}, nil
}
func TestSDKMetricBatch(t *testing.T) {
	t.Setenv(deployment.OTLPEnv, "")
	sink := new(metricRecorder)
	m := &machine{events: make(chan point, 2)}
	m.Slot = "miso02"
	m.event("Wake", 7)
	m.publish(t.Context(), result{}, time.Time{}, sink)
	m.publish(t.Context(), result{Power: "running"}, time.Now(), sink)
	if len(sink.batches) != 1 {
		t.Fatal(sink.batches)
	}
	b := sink.batches[0]
	if aws.ToString(b.Namespace) != deployment.TagPrefix+"/Workstations" || len(b.MetricData) != 5 {
		t.Fatal(b)
	}
	for _, d := range b.MetricData {
		if len(d.Dimensions) != 1 || aws.ToString(d.Dimensions[0].Name) != "Slot" || aws.ToString(d.Dimensions[0].Value) != m.Slot {
			t.Fatal(d)
		}
	}
	if aws.ToString(b.MetricData[0].MetricName) != "Wake" || aws.ToFloat64(b.MetricData[0].Value) != 7 {
		t.Fatal("lost wake")
	}
}
