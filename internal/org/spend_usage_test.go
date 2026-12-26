package org

import (
	"context"
	"encoding/json"
	"math"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

const (
	usageControllerID = "i-11111111111111111"
	usageGuardID      = "i-22222222222222222"
	usageGuestID      = "i-33333333333333333"
	usageGuest        = "dev:" + usageGuestID + ":standard"
)

func TestUsageInputs(t *testing.T) {
	for _, s := range []string{usageGuest, usageGuest + ":125", usageGuest + ":500:300", "guest-2:" + usageGuestID + ":memory:250:500", "guest-3:" + usageGuestID + ":large"} {
		if err := validateUsage(7, usageControllerID, usageGuardID, []string{s}); err != nil {
			t.Fatal(s, err)
		}
	}
	for _, tt := range []struct {
		days       int
		controller string
		seats      []string
	}{
		{0, usageControllerID, []string{usageGuest}}, {8, usageControllerID, []string{usageGuest}},
		{1, usageControllerID, nil}, {1, usageControllerID, make([]string, 60)},
		{1, "wrong", []string{usageGuest}}, {1, usageGuardID, []string{usageGuest}}, {1, usageGuestID, []string{usageGuest}},
		{1, usageControllerID, []string{usageGuest + ":100"}}, {1, usageControllerID, []string{usageGuest + ":125:128"}},
		{1, usageControllerID, []string{usageGuest, "other:" + usageGuestID + ":large"}},
		{1, usageControllerID, []string{usageGuest, "dev:i-44444444444444444:standard"}},
	} {
		if _, err := usageSpend(t.Context(), nil, nil, spendScope{}, time.Now(), tt.days, tt.controller, usageGuardID, tt.seats); err == nil {
			t.Errorf("accepted %+v", tt)
		}
	}
}

type usageFixture struct {
	t         *testing.T
	end       time.Time
	instances []ec2types.Instance
	volumes   []ec2types.Volume
	nats      []ec2types.NatGateway
	points    map[string][]cwtypes.Datapoint
	calls     []*cloudwatch.GetMetricStatisticsInput
}

func (f *usageFixture) DescribeInstances(_ context.Context, in *ec2.DescribeInstancesInput, _ ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error) {
	if !reflect.DeepEqual(in.InstanceIds, []string{usageControllerID, usageGuardID, usageGuestID}) {
		f.t.Fatal("unexpected instance request", in.InstanceIds)
	}
	return &ec2.DescribeInstancesOutput{Reservations: []ec2types.Reservation{{Instances: f.instances}}}, nil
}
func (f *usageFixture) DescribeVolumes(_ context.Context, in *ec2.DescribeVolumesInput, _ ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error) {
	if len(in.VolumeIds) != len(f.volumes) {
		f.t.Fatal("expected one batched volume request")
	}
	return &ec2.DescribeVolumesOutput{Volumes: f.volumes}, nil
}
func (f *usageFixture) DescribeNatGateways(_ context.Context, in *ec2.DescribeNatGatewaysInput, _ ...func(*ec2.Options)) (*ec2.DescribeNatGatewaysOutput, error) {
	if len(in.Filter) != 2 || in.Filter[0].Values[0] != "vpc-1" || in.Filter[1].Values[0] != "available" {
		f.t.Fatal("missing NAT filters")
	}
	return &ec2.DescribeNatGatewaysOutput{NatGateways: f.nats}, nil
}
func (f *usageFixture) GetMetricStatistics(_ context.Context, in *cloudwatch.GetMetricStatisticsInput, _ ...func(*cloudwatch.Options)) (*cloudwatch.GetMetricStatisticsOutput, error) {
	if *in.Period != 60 || len(in.Dimensions) != 1 {
		f.t.Fatal("wrong period or dimension count")
	}
	if *in.MetricName == "Running" {
		if *in.Namespace != "Demo/Workstations" || *in.Dimensions[0].Name != "Slot" || *in.Dimensions[0].Value != "dev" ||
			!reflect.DeepEqual(in.Statistics, []cwtypes.Statistic{"Minimum", "Maximum", "SampleCount"}) {
			f.t.Fatal("incorrect usage query")
		}
	} else if *in.Namespace != "AWS/NATGateway" || *in.Dimensions[0].Name != "NatGatewayId" || *in.Dimensions[0].Value != "nat-id" || in.Statistics[0] != "Sum" {
		f.t.Fatal("incorrect traffic query")
	}
	f.calls = append(f.calls, in)
	return &cloudwatch.GetMetricStatisticsOutput{Datapoints: f.points[*in.MetricName]}, nil
}

func usageSetup(t *testing.T) *usageFixture {
	f := &usageFixture{t: t, end: time.Date(2026, 12, 23, 9, 57, 0, 0, time.UTC), points: map[string][]cwtypes.Datapoint{}}
	since := f.end.Add(-time.Hour)
	tag := func(k, v string) ec2types.Tag { return ec2types.Tag{Key: aws.String(k), Value: aws.String(v)} }
	f.nats = []ec2types.NatGateway{{NatGatewayId: aws.String("nat-id"), CreateTime: &since, Tags: []ec2types.Tag{tag("Name", "demo-workstations-foundation-miso-nat")}}}
	addDisk := func(id string, size, throughput int32) ec2types.InstanceBlockDeviceMapping {
		f.volumes = append(f.volumes, ec2types.Volume{VolumeId: &id, Size: &size, Throughput: &throughput, Iops: aws.Int32(3000), VolumeType: "gp3", CreateTime: &since})
		return ec2types.InstanceBlockDeviceMapping{DeviceName: &id, Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: &id}}
	}
	for _, m := range []struct {
		id, role string
		kind     ec2types.InstanceType
		size     int32
	}{
		{usageControllerID, "controller", "t3.small", 32}, {usageGuardID, "guard", "t3.micro", 16}, {usageGuestID, "managed", "m6a.2xlarge", 500},
	} {
		f.instances = append(f.instances, ec2types.Instance{InstanceId: &m.id, InstanceType: m.kind, VpcId: aws.String("vpc-1"), RootDeviceName: &m.role,
			LaunchTime: &since, State: &ec2types.InstanceState{Name: "running"}, BlockDeviceMappings: []ec2types.InstanceBlockDeviceMapping{addDisk(m.role, m.size, 125)},
			Tags: []ec2types.Tag{tag("Project", "demo-workstations"), tag("DemoWorkstation", m.role), tag("DemoSlot", "dev")}})
	}
	f.instances[2].LaunchTime = aws.Time(f.end.Add(-time.Minute)) // Recently resumed.
	return f
}
func (f *usageFixture) report(spec string) (any, error) {
	return usageSpend(f.t.Context(), f, f, spendScope{Project: "demo-workstations", Namespace: "Demo/Workstations"}, f.end.Add(3*time.Minute+42*time.Second), 1, usageControllerID, usageGuardID, []string{spec})
}

func TestUsageCosts(t *testing.T) {
	for _, dual := range []bool{false, true} {
		f := usageSetup(t)
		spec, monthly := usageGuest, 40.0
		if dual {
			spec, monthly = usageGuest+":250:300", 29.0
			f.volumes[2].Size = aws.Int32(128)
			f.volumes[2].Throughput = aws.Int32(250)
			f.volumes = append(f.volumes, ec2types.Volume{VolumeId: aws.String("data"), Size: aws.Int32(172), Throughput: aws.Int32(125), Iops: aws.Int32(3000), VolumeType: "gp3", CreateTime: f.volumes[2].CreateTime})
			f.instances[2].BlockDeviceMappings = append(f.instances[2].BlockDeviceMappings, ec2types.InstanceBlockDeviceMapping{DeviceName: aws.String("/data"), Ebs: &ec2types.EbsInstanceBlockDevice{VolumeId: aws.String("data")}})
			f.nats[0].Tags[0].Value = aws.String("demo-workstations-foundation-nat")
		}
		point := cwtypes.Datapoint{Timestamp: aws.Time(f.end.Add(-time.Minute)), Sum: aws.Float64(1e9)}
		for counters := 0; counters <= 2; counters++ {
			if counters == 1 {
				f.points["BytesInFromSource"] = []cwtypes.Datapoint{point}
			}
			if counters == 2 {
				point.Sum = aws.Float64(2e9)
				f.points["BytesInFromDestination"] = []cwtypes.Datapoint{point}
			}
			out, err := f.report(spec)
			if err != nil {
				t.Fatal(err)
			}
			body, err := json.Marshal(out)
			if err != nil {
				t.Fatal(err)
			}
			var r struct {
				Seats      map[string]seatUsage
				Partial    float64  `json:"partial_estimate_usd"`
				Upper      float64  `json:"if_all_missing_minutes_running_usd"`
				Processing *float64 `json:"nat_processing_usd"`
				Missing    []string `json:"missing_nat_counters"`
			}
			if err := json.Unmarshal(body, &r); err != nil {
				t.Fatal(err)
			}
			want := .0812 + (monthly+48*.08)/730 + []float64{0, .045, .135}[counters]
			if r.Seats["dev"].Missing != 60 || len(r.Missing) != 2-counters || (r.Processing == nil) != (counters == 0) ||
				math.Abs(r.Partial-want) > 1e-10 || math.Abs(r.Upper-want-.3456) > 1e-10 {
				t.Fatalf("expected %f, got %s", want, body)
			}
		}
	}
}

func TestUsageSamplesAndWindows(t *testing.T) {
	f := usageSetup(t)
	start := f.end.AddDate(0, 0, -7)
	_, err := usageBuckets(t.Context(), f, start, f.end, "Demo/Workstations", "Running", "Slot", "dev", "Minimum", "Maximum", "SampleCount")
	if err != nil || len(f.calls) != 7 {
		t.Fatal(len(f.calls), err)
	}
	for i, c := range f.calls {
		if !c.StartTime.Equal(start.AddDate(0, 0, i)) || c.EndTime.Sub(*c.StartTime) != 24*time.Hour {
			t.Fatal(c.StartTime, c.EndTime)
		}
	}
	rows := []cwtypes.Datapoint{
		{Timestamp: aws.Time(f.end.Add(-time.Minute)), Minimum: aws.Float64(0), Maximum: aws.Float64(1), SampleCount: aws.Float64(2)},
		{Timestamp: aws.Time(f.end.Add(-2 * time.Minute)), Minimum: aws.Float64(0), Maximum: aws.Float64(0), SampleCount: aws.Float64(2)},
	}
	f.points["Running"] = rows
	out, err := f.report(usageGuest)
	if err != nil {
		t.Fatal(err)
	}
	row := out.(map[string]any)["seats"].(map[string]seatUsage)["dev"]
	if row.Running != 1 || row.Missing != 58 || row.Extra != 2 || row.Conflicts != 1 || math.Abs(row.Total-.00576-2*40./43800) > 1e-10 || math.Abs(row.Avoided-.00576) > 1e-10 {
		t.Fatal(row)
	}
	rows[1].Timestamp = rows[0].Timestamp
	if _, err = f.report(usageGuest); err == nil {
		t.Fatal("duplicate minute accepted")
	}
	rows[1].Timestamp = aws.Time(f.end.Add(-3 * time.Minute))
	rows[0].Maximum = aws.Float64(2)
	if _, err = f.report(usageGuest); err == nil {
		t.Fatal("invalid power accepted")
	}
}

func TestUsageRejectsDrift(t *testing.T) {
	for reason, corrupt := range map[string]func(*usageFixture){
		"tags":       func(f *usageFixture) { f.instances[0].Tags = nil },
		"VPC":        func(f *usageFixture) { f.instances[1].VpcId = aws.String("foreign") },
		"slot":       func(f *usageFixture) { f.instances[2].Tags[2].Value = aws.String("another") },
		"running":    func(f *usageFixture) { f.instances[1].State.Name = "stopped" },
		"throughput": func(f *usageFixture) { f.volumes[2].Throughput = aws.Int32(250) },
		"root":       func(f *usageFixture) { f.instances[2].RootDeviceName = aws.String("missing") },
		"NAT":        func(f *usageFixture) { f.nats[0].Tags = nil },
	} {
		t.Run(reason, func(t *testing.T) {
			f := usageSetup(t)
			corrupt(f)
			if _, err := f.report(usageGuest); err == nil || !strings.Contains(err.Error(), reason) || len(f.calls) != 0 {
				t.Fatalf("expected inventory rejection, got %v", err)
			}
		})
	}
}
