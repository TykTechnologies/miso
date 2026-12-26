package org

import (
	"context"
	"fmt"
	"math"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudwatch"
	cwtypes "github.com/aws/aws-sdk-go-v2/service/cloudwatch/types"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
)

type usageEC2 interface {
	DescribeInstances(context.Context, *ec2.DescribeInstancesInput, ...func(*ec2.Options)) (*ec2.DescribeInstancesOutput, error)
	DescribeVolumes(context.Context, *ec2.DescribeVolumesInput, ...func(*ec2.Options)) (*ec2.DescribeVolumesOutput, error)
	DescribeNatGateways(context.Context, *ec2.DescribeNatGatewaysInput, ...func(*ec2.Options)) (*ec2.DescribeNatGatewaysOutput, error)
}

type usageCloudWatch interface {
	GetMetricStatistics(context.Context, *cloudwatch.GetMetricStatisticsInput, ...func(*cloudwatch.Options)) (*cloudwatch.GetMetricStatisticsOutput, error)
}

type usageNode struct {
	id, role, slot, instanceType string
	hourly                       float64
	rootGiB, throughput          int32
	launched, created            time.Time
	monthlyDisk, elapsedDisk     float64
}

func validateUsage(days int, controller, guard string, seats []string) error {
	_, err := usageNodes(days, controller, guard, seats)
	return err
}

func usageNodes(days int, controller, guard string, seats []string) ([]usageNode, error) {
	if days < 1 || days > 7 || len(seats) < 1 || len(seats) > 59 {
		return nil, fmt.Errorf("usage requires 1 to 7 days and 1 to 59 seats")
	}
	instanceID := regexp.MustCompile(`^i-[a-f0-9]{17}$`)
	if !instanceID.MatchString(controller) || !instanceID.MatchString(guard) || controller == guard {
		return nil, fmt.Errorf("expected distinct EC2 instance IDs for --controller and --guard")
	}
	nodes := []usageNode{
		{id: controller, role: "controller", instanceType: "t3.small", hourly: .0208, rootGiB: 32, throughput: 125},
		{id: guard, role: "guard", instanceType: "t3.micro", hourly: .0104, rootGiB: 16, throughput: 125},
	}
	ids := map[string]bool{controller: true, guard: true}
	slots := map[string]bool{}
	seat := regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,23}):(i-[a-f0-9]{17}):(standard|memory|large)(?::(125|250|500)(?::(300|500))?)?$`)
	for _, spec := range seats {
		m := seat.FindStringSubmatch(spec)
		if m == nil {
			return nil, fmt.Errorf("expected --seat SLOT:INSTANCE_ID:standard|memory|large[:125|250|500[:300|500]]")
		}
		if slots[m[1]] || ids[m[2]] {
			return nil, fmt.Errorf("expected unique slots and instance IDs")
		}
		slots[m[1]], ids[m[2]] = true, true
		n := usageNode{slot: m[1], id: m[2], role: "managed", throughput: 125, rootGiB: 500}
		n.hourly = map[string]float64{"standard": .3456, "memory": .5292, "large": .6912}[m[3]]
		n.instanceType = map[string]string{"standard": "m6a.2xlarge", "memory": "r7i.2xlarge", "large": "m6a.4xlarge"}[m[3]]
		switch m[4] {
		case "250":
			n.throughput = 250
		case "500":
			n.throughput = 500
		}
		if m[5] == "300" {
			n.rootGiB = 128
		}
		nodes = append(nodes, n)
	}
	return nodes, nil
}

func usageTag(tags []ec2types.Tag, key string) string {
	for _, tag := range tags {
		if aws.ToString(tag.Key) == key {
			return aws.ToString(tag.Value)
		}
	}
	return ""
}

func elapsedHours(start, end, created time.Time) float64 {
	if created.After(start) {
		start = created
	}
	return max(0, end.Sub(start).Hours())
}

// Validate the complete requested inventory before charging for any samples.
// All IDs are explicit and bounded, so instances and volumes each need one read.
func usageInventory(ctx context.Context, api usageEC2, scope spendScope, nodes []usageNode, start, end time.Time) (ec2types.NatGateway, error) {
	var nat ec2types.NatGateway
	ids := make([]string, len(nodes))
	for i, n := range nodes {
		ids[i] = n.id
	}
	out, err := api.DescribeInstances(ctx, &ec2.DescribeInstancesInput{InstanceIds: ids})
	if err != nil {
		return nat, fmt.Errorf("describe usage instances: %w", err)
	}
	instances := map[string]ec2types.Instance{}
	var volumes []string
	for _, r := range out.Reservations {
		for _, v := range r.Instances {
			instances[aws.ToString(v.InstanceId)] = v
			for _, d := range v.BlockDeviceMappings {
				if d.Ebs == nil || aws.ToString(d.Ebs.VolumeId) == "" {
					return nat, fmt.Errorf("expected EBS storage")
				}
				volumes = append(volumes, *d.Ebs.VolumeId)
			}
		}
	}
	vpc := aws.ToString(instances[ids[0]].VpcId)
	if vpc == "" || len(instances) != len(nodes) || out.NextToken != nil || len(volumes) == 0 {
		return nat, fmt.Errorf("incomplete EC2 inventory")
	}
	prefix := strings.TrimSuffix(scope.Namespace, "/Workstations")
	for i, n := range nodes {
		v := instances[n.id]
		if aws.ToString(v.VpcId) != vpc || usageTag(v.Tags, "Project") != scope.Project ||
			usageTag(v.Tags, prefix+"Workstation") != n.role || string(v.InstanceType) != n.instanceType {
			return nat, fmt.Errorf("check %s instance type, VPC and ownership tags for %s", n.role, n.id)
		}
		if n.slot != "" {
			if usageTag(v.Tags, prefix+"Slot") != n.slot {
				return nat, fmt.Errorf("unexpected slot for %s", n.id)
			}
		} else {
			if v.State == nil || v.State.Name != ec2types.InstanceStateNameRunning || v.LaunchTime == nil {
				return nat, fmt.Errorf("expected running %s", n.role)
			}
			nodes[i].launched = *v.LaunchTime
		}
	}
	storage, err := api.DescribeVolumes(ctx, &ec2.DescribeVolumesInput{VolumeIds: volumes})
	if err != nil {
		return nat, fmt.Errorf("describe usage volumes: %w", err)
	}
	if storage.NextToken != nil || len(storage.Volumes) != len(volumes) {
		return nat, fmt.Errorf("incomplete EBS inventory")
	}
	disks := map[string]ec2types.Volume{}
	for _, d := range storage.Volumes {
		disks[aws.ToString(d.VolumeId)] = d
	}
	for i := range nodes {
		n := &nodes[i]
		v := instances[n.id]
		count := 1
		if n.rootGiB == 128 {
			count = 2
		}
		if len(v.BlockDeviceMappings) != count {
			return nat, fmt.Errorf("check disk count for %s (use :300 for two disks or :500 for one)", n.id)
		}
		for _, mapping := range v.BlockDeviceMappings {
			id := *mapping.Ebs.VolumeId
			d := disks[id]
			delete(disks, id)
			size, throughput := int32(172), int32(125)
			root := v.RootDeviceName != nil && aws.ToString(mapping.DeviceName) == *v.RootDeviceName
			if !root && count == 1 {
				return nat, fmt.Errorf("missing root disk for %s", n.id)
			}
			if root {
				size, throughput = n.rootGiB, n.throughput
			}
			if d.VolumeType != ec2types.VolumeTypeGp3 || aws.ToInt32(d.Iops) != 3000 ||
				aws.ToInt32(d.Size) != size || aws.ToInt32(d.Throughput) != throughput || d.CreateTime == nil {
				return nat, fmt.Errorf("check gp3 storage size, IOPS and throughput for %s", n.id)
			}
			if root {
				if !n.created.IsZero() {
					return nat, fmt.Errorf("duplicate root disk for %s", n.id)
				}
				n.created = *d.CreateTime
			}
			monthly := float64(size)*.08 + float64(throughput-125)*.04
			n.monthlyDisk += monthly
			n.elapsedDisk += elapsedHours(start, end, *d.CreateTime) * monthly / 730
		}
		if n.created.IsZero() {
			return nat, fmt.Errorf("missing root disk for %s", n.id)
		}
	}
	gateways, err := api.DescribeNatGateways(ctx, &ec2.DescribeNatGatewaysInput{Filter: []ec2types.Filter{
		{Name: aws.String("vpc-id"), Values: []string{vpc}},
		{Name: aws.String("state"), Values: []string{"available"}},
	}})
	if err != nil {
		return nat, fmt.Errorf("describe usage NAT gateway: %w", err)
	}
	if len(gateways.NatGateways) != 1 || gateways.NextToken != nil {
		return nat, fmt.Errorf("expected one available NAT gateway in workstation VPC")
	}
	nat = gateways.NatGateways[0]
	name := usageTag(nat.Tags, "Name")
	if nat.CreateTime == nil || aws.ToString(nat.NatGatewayId) == "" ||
		(name != scope.Project+"-foundation-nat" && name != scope.Project+"-"+foundationSuffix+"-nat") {
		return nat, fmt.Errorf("check NAT gateway ownership and creation time")
	}
	return nat, nil
}

// GetMetricStatistics accepts 1,440 one-minute buckets, in arbitrary order.
func usageBuckets(ctx context.Context, cw usageCloudWatch, start, end time.Time, namespace, metric, dimension, value string, stats ...cwtypes.Statistic) ([]cwtypes.Datapoint, error) {
	var points []cwtypes.Datapoint
	for start.Before(end) {
		until := start.Add(24 * time.Hour)
		if until.After(end) {
			until = end
		}
		out, err := cw.GetMetricStatistics(ctx, &cloudwatch.GetMetricStatisticsInput{
			Namespace: aws.String(namespace), MetricName: aws.String(metric),
			Dimensions: []cwtypes.Dimension{{Name: aws.String(dimension), Value: aws.String(value)}},
			StartTime:  aws.Time(start), EndTime: aws.Time(until), Period: aws.Int32(60), Statistics: stats,
		})
		if err != nil {
			return nil, fmt.Errorf("read %s for %s: %w", metric, value, err)
		}
		seen := map[int64]bool{}
		for _, p := range out.Datapoints {
			if p.Timestamp == nil || p.Timestamp.Before(start) || !p.Timestamp.Before(until) || seen[p.Timestamp.Unix()/60] {
				return nil, fmt.Errorf("unexpected or duplicate %s minute for %s", metric, value)
			}
			seen[p.Timestamp.Unix()/60] = true
		}
		points = append(points, out.Datapoints...)
		start = until
	}
	return points, nil
}

type seatUsage struct {
	Observed       int     `json:"minutes_observed"`
	Running        int     `json:"minutes_running"`
	Missing        int     `json:"minutes_missing"`
	Extra          int     `json:"extra_samples"`
	Conflicts      int     `json:"conflicting_minutes"`
	Compute        float64 `json:"compute_usd"`
	Storage        float64 `json:"storage_observed_usd"`
	Total          float64 `json:"seat_usd"`
	Avoided        float64 `json:"avoided_usd"`
	ElapsedStorage float64 `json:"storage_elapsed_usd"`
}

func usageMinutes(points []cwtypes.Datapoint, n usageNode, minutes int) (seatUsage, error) {
	row := seatUsage{Observed: len(points), Missing: minutes - len(points), ElapsedStorage: n.elapsedDisk}
	for _, p := range points {
		if p.Minimum == nil || p.Maximum == nil || p.SampleCount == nil ||
			(*p.Minimum != 0 && *p.Minimum != 1) || (*p.Maximum != 0 && *p.Maximum != 1) ||
			*p.Minimum > *p.Maximum || *p.SampleCount < 1 || float64(int(*p.SampleCount)) != *p.SampleCount {
			return row, fmt.Errorf("invalid Running statistics for %s", n.slot)
		}
		row.Extra += int(*p.SampleCount) - 1
		row.Running += int(*p.Maximum) // A conflicting minute counts once, as running.
		if *p.Minimum != *p.Maximum {
			row.Conflicts++
		}
	}
	row.Compute = float64(row.Running) * n.hourly / 60
	row.Storage = float64(row.Observed) * n.monthlyDisk / (730 * 60)
	row.Total = row.Compute + row.Storage
	row.Avoided = float64(row.Observed-row.Running) * n.hourly / 60
	return row, nil
}

func usageSpend(ctx context.Context, cw usageCloudWatch, api usageEC2, scope spendScope, now time.Time, days int, controller, guard string, seats []string) (any, error) {
	nodes, err := usageNodes(days, controller, guard, seats)
	if err != nil {
		return nil, err
	}
	end := now.UTC().Truncate(time.Minute).Add(-3 * time.Minute)
	start := end.AddDate(0, 0, -days)
	nat, err := usageInventory(ctx, api, scope, nodes, start, end)
	if err != nil {
		return nil, err
	}
	rows := map[string]seatUsage{}
	var shared, subtotal, missingCompute float64
	for _, n := range nodes {
		if n.slot == "" {
			shared += elapsedHours(start, end, n.launched)*n.hourly + n.elapsedDisk
			continue
		}
		// A resume updates LaunchTime. Use root creation time for guest age.
		since := n.created.Truncate(time.Minute)
		if since.Before(start) {
			since = start
		}
		points, err := usageBuckets(ctx, cw, since, end, scope.Namespace, "Running", "Slot", n.slot, "Minimum", "Maximum", "SampleCount")
		if err != nil {
			return nil, err
		}
		row, err := usageMinutes(points, n, max(0, int(end.Sub(since).Minutes())))
		if err != nil {
			return nil, err
		}
		rows[n.slot] = row
		subtotal += row.Compute + row.ElapsedStorage // Storage accrues during telemetry gaps.
		missingCompute += float64(row.Missing) * n.hourly / 60
	}
	var gb, processing *float64
	missing := []string{}
	// Only count inbound bytes on each side. Outbound repeats the same traffic.
	for _, metric := range []string{"BytesInFromSource", "BytesInFromDestination"} {
		points, err := usageBuckets(ctx, cw, start, end, "AWS/NATGateway", metric, "NatGatewayId", *nat.NatGatewayId, "Sum")
		if err != nil {
			return nil, err
		}
		if len(points) == 0 {
			missing = append(missing, metric)
			continue
		}
		if gb == nil {
			gb = new(float64)
		}
		for _, p := range points {
			if p.Sum == nil || *p.Sum < 0 || math.IsNaN(*p.Sum) || math.IsInf(*p.Sum, 0) {
				return nil, fmt.Errorf("invalid %s sum", metric)
			}
			*gb += *p.Sum / 1e9
		}
	}
	if gb != nil {
		processing = aws.Float64(*gb * .045)
		subtotal += *processing
	}
	natCharge := math.Ceil(elapsedHours(start, end, *nat.CreateTime)) * .05
	subtotal += shared + natCharge
	return map[string]any{
		"basis":    "Partial list price estimates. See docs/costs.md for exclusions.",
		"from_utc": start, "until_utc_exclusive": end,
		"seats": rows, "partial_estimate_usd": subtotal,
		"if_all_missing_minutes_running_usd": subtotal + missingCompute,
		"shared_compute_and_disks_usd":       shared, "nat_and_ipv4_usd": natCharge,
		"missing_nat_counters": missing, "nat_decimal_gb": gb, "nat_processing_usd": processing,
	}, nil
}
