"""CloudWatch usage estimates and a separate read-only Cost Explorer report."""

import argparse
import json
import re
from collections import defaultdict
from datetime import date, datetime, timedelta, timezone
from decimal import Decimal
from math import ceil


def seat_usage(points, seat, minutes):
    # One CloudWatch bucket per minute. On conflicting states count the
    # minute as running and flag it. Never infer stopped time from a gap.
    if any(p["Minimum"] not in (0, 1) or p["Maximum"] not in (0, 1) for p in points):
        raise ValueError("unrecognized power value")
    observed = len(points)
    running = sum(p["Maximum"] for p in points)
    compute = running * seat.hourly / 60
    storage = observed * seat.storage / (730 * 60)
    return {
        "minutes_observed": observed,
        "minutes_running": running,
        "minutes_missing": minutes - observed,
        "extra_samples": sum(p["SampleCount"] - 1 for p in points),
        "conflicting_minutes": sum(p["Minimum"] != p["Maximum"] for p in points),
        "compute_usd": compute,
        "storage_observed_usd": storage,
        "seat_usd": compute + storage,
        "avoided_usd": (observed - running) * seat.hourly / 60,
    }


def buckets(cw, start, end, ns, metric, dimension, value, stats):
    # AWS GetMetricStatistics accepts at most 1,440 points per call.
    while start < end:
        until = min(start + timedelta(days=1), end)
        yield from cw.get_metric_statistics(
            Namespace=ns, MetricName=metric, Dimensions=[{"Name": dimension, "Value": value}],
            StartTime=start, EndTime=until, Period=60, Statistics=stats,
        )["Datapoints"]
        start = until


def report(cw, ec2, args, nodes, now):
    # Allow recent CloudWatch samples to settle before reporting gaps.
    end = now.replace(second=0, microsecond=0) - timedelta(minutes=3)
    start = end - timedelta(days=args.reconcile)
    (vpc,) = {n["VpcId"] for n in nodes.values()}
    (nat,) = ec2.describe_nat_gateways(Filter=[
        {"Name": "vpc-id", "Values": [vpc]}, {"Name": "state", "Values": ["available"]},
    ])["NatGateways"]
    if {"Key": "Name", "Value": "miso-workstations-foundation-nat"} not in nat["Tags"]:
        raise ValueError("check pilot NAT ownership")

    def hours(since):
        return max(0, (end - max(start, since)).total_seconds() / 3600)

    seats = {}
    subtotal = 0
    missing_compute = 0
    for seat in args.seat:
        # Always use root creation time. EC2 LaunchTime changes on resume.
        node = nodes[seat.instance]
        (root,) = [v["Ebs"]["VolumeId"] for v in node["BlockDeviceMappings"]
                   if v["DeviceName"] == node["RootDeviceName"]]
        ids = [d["Ebs"]["VolumeId"] for d in node["BlockDeviceMappings"]]
        disks = ec2.describe_volumes(VolumeIds=ids)["Volumes"]
        if len(disks) != (1 if seat.storage_gib == 500 else 2) or any(v["VolumeType"] != "gp3" or v["Iops"] != 3000 for v in disks):
            raise ValueError("check pilot disks before estimating spend")
        (root_disk,) = [v for v in disks if v["VolumeId"] == root]
        if root_disk["Throughput"] != seat.throughput or root_disk["Size"] != (500 if seat.storage_gib == 500 else 128):
            raise ValueError("check root volume before estimating spend")
        if seat.storage_gib == 300:
            (data_disk,) = [v for v in disks if v["VolumeId"] != root]
            if data_disk["Size"] != 172 or data_disk["Throughput"] != 125:
                raise ValueError("check data volume before estimating spend")
        since = max(start, root_disk["CreateTime"].replace(second=0, microsecond=0))
        points = list(buckets(cw, since, end, "Miso/Workstations", "Running", "Slot", seat.slot,
                              ["Minimum", "Maximum", "SampleCount"]))
        row = seat_usage(points, seat, round(hours(since) * 60))
        # Storage accrues even if the controller was down or not installed yet.
        row["storage_elapsed_usd"] = sum(
            hours(d["CreateTime"]) * (d["Size"] * 0.08 + (d["Throughput"] - 125) * 0.04) / 730
            for d in disks
        )
        subtotal += row["compute_usd"] + row["storage_elapsed_usd"]
        missing_compute += row["minutes_missing"] * seat.hourly / 60
        seats[seat.slot] = row

    # Estimate current shared infrastructure only, prorating the hourly
    # rates and assuming continuous operation since the latest starts.
    shared = 0
    for key, expected, rate, disk in [(args.controller, "t3.small", 0.0208, 32),
                                      (args.guard, "t3.micro", 0.0104, 16)]:
        node = nodes[key]
        if node["InstanceType"] != expected or node["State"]["Name"] != "running":
            raise ValueError("check shared instances before estimating spend")
        (mapping,) = node["BlockDeviceMappings"]
        (root,) = ec2.describe_volumes(VolumeIds=[mapping["Ebs"]["VolumeId"]])["Volumes"]
        if (root["VolumeType"], root["Size"], root["Throughput"], root["Iops"]) != ("gp3", disk, 125, 3000):
            raise ValueError("check shared storage before estimating spend")
        shared += hours(node["LaunchTime"]) * rate + hours(root["CreateTime"]) * disk * 0.08 / 730
    # Only inbound bytes on the two sides of the gateway. Adding outbound
    # as well would count the same transfer twice.
    traffic = {}
    for metric in ("BytesInFromSource", "BytesInFromDestination"):
        readings = list(buckets(cw, start, end, "AWS/NATGateway", metric,
                                "NatGatewayId", nat["NatGatewayId"], ["Sum"]))
        traffic[metric] = sum(p["Sum"] for p in readings) if readings else None
    nat_gb = sum(n for n in traffic.values() if n is not None) / 1e9 if any(
        n is not None for n in traffic.values()) else None
    nat_hours = ceil(hours(nat["CreateTime"]))
    subtotal += shared + nat_hours * 0.05 + (nat_gb or 0) * 0.045
    return {
        "basis": "Partial list price estimates, not billing. See docs/costs.md for exclusions.",
        "from_utc": start.isoformat(), "until_utc_exclusive": end.isoformat(),
        "seats": seats,
        "partial_estimate_usd": subtotal,
        "if_all_missing_minutes_running_usd": subtotal + missing_compute,
        "shared_compute_and_disks_usd": shared,
        "nat_and_ipv4_usd": nat_hours * 0.05,
        "missing_nat_counters": [k for k, n in traffic.items() if n is None],
        "nat_decimal_gb": nat_gb, "nat_processing_usd": None if nat_gb is None else nat_gb * 0.045,
    }


STACK_TAG = "aws:cloudformation:stack-name"
PROJECT = "miso-workstations"


def billing_period(month, today):
    if not re.fullmatch(r"[0-9]{4}-[0-9]{2}", month):
        raise ValueError("expected YYYY-MM")
    start = date.fromisoformat(month + "-01")
    if start > today:
        raise ValueError("future month")
    next_month = (start + timedelta(days=31)).replace(day=1)
    return {"Start": start.isoformat(), "End": min(today + timedelta(days=1), next_month).isoformat()}


def stack_categories(assignments):
    # Never infer a developer from a prefix. Slots and generations can both contain '-'.
    mapping = {f"{PROJECT}-{name}": "shared" for name in ("controller", "foundation", "perimeter")}
    for name in (
        "benchmark", "builder", "candidate", "release", "speed", "trial",
        "ci16-226f45a856-foundation", "ci16-226f45a856-perimeter",
    ):
        mapping[f"{PROJECT}-{name}"] = "validation"
    for spec in assignments:
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,23}:[a-z0-9][a-z0-9-]{0,23}", spec):
            raise ValueError("expected slot:generation")
        slot, generation = spec.split(":")
        name = f"{PROJECT}-{slot}-{generation}"
        if name in mapping:
            raise ValueError("duplicate or ambiguous stack mapping")
        mapping[name] = f"seat/{slot}"
    return mapping


def usd(metrics):
    metric = metrics["UnblendedCost"]
    value = Decimal(metric["Amount"])
    if metric["Unit"] != "USD" or not value.is_finite():
        raise ValueError("invalid billing amount or currency")
    return value


def billing(ce, period, assignments):
    from dashboard import ACCOUNT

    categories = stack_categories(assignments)
    query = dict(
        TimePeriod=period,
        Granularity="MONTHLY",
        Metrics=["UnblendedCost"],
        Filter={"And": [
            {"Dimensions": {"Key": "LINKED_ACCOUNT", "Values": [ACCOUNT]}},
            {"Tags": {"Key": "Project", "Values": [PROJECT]}},
        ]},
    )
    summary = ce.get_cost_and_usage(**query)
    if summary.get("NextPageToken"):
        raise ValueError("incomplete monthly control total")
    (control,) = summary["ResultsByTime"]
    if control["TimePeriod"] != period or not isinstance(control.get("Estimated"), bool):
        raise ValueError("unexpected billing period or estimate flag")
    total = usd(control["Total"])
    query["GroupBy"] = [{"Type": "TAG", "Key": STACK_TAG}]
    amounts = defaultdict(Decimal)
    estimated = control["Estimated"]
    unallocated = defaultdict(Decimal)
    by_stack = {f"{PROJECT}-{item.replace(':', '-')}": item for item in assignments}
    seen = set()
    tokens = set()
    while True:
        response = ce.get_cost_and_usage(**query)
        (row,) = response["ResultsByTime"]
        if row["TimePeriod"] != period or not isinstance(row.get("Estimated"), bool):
            raise ValueError("unexpected Cost Explorer period or estimate flag")
        estimated |= row["Estimated"]
        for group in row["Groups"]:
            (key,) = group["Keys"]
            if not key.startswith(STACK_TAG + "$") or key in seen:
                raise ValueError("unexpected or duplicate cost group")
            seen.add(key)
            stack = key.removeprefix(STACK_TAG + "$")
            category = categories.get(stack, "unallocated")
            amount = usd(group["Metrics"])
            amounts[category] += amount
            if category == "unallocated":
                unallocated["unknown_stack" if stack else "no_stack_tag"] += amount
            by_stack.pop(stack, None)
        token = response.get("NextPageToken")
        if not token:
            break
        if token in tokens:
            raise ValueError("repeated billing page")
        query["NextPageToken"] = token
        tokens.add(token)
    if not seen:
        raise ValueError("no tagged billing data available")
    # CE rounds each group independently. Reject differences above one microdollar.
    if abs(sum(amounts.values()) - total) > Decimal("0.000001"):
        raise ValueError("grouped charges do not match the tagged total")
    return {
        "basis": "AWS Cost Explorer, Project=miso-workstations, unblended USD. Do not add to usage estimates.",
        "from_utc": period["Start"], "until_utc_exclusive": period["End"],
        "aws_estimated": estimated,
        "tagged_usd": format(total, "f"),
        "assignments_without_rows": sorted(by_stack.values()),
        "unallocated_detail_usd": {k: format(v, "f") for k, v in sorted(unallocated.items())},
        "by_category_usd": {key: format(value, "f") for key, value in sorted(amounts.items())},
    }


def main():
    import boto3
    from botocore.config import Config
    from dashboard import ACCOUNT, REGION

    parser = argparse.ArgumentParser(description="Read one month of project-tagged AWS costs")
    parser.add_argument("--month", required=True, metavar="YYYY-MM")
    parser.add_argument("--assignment", action="append", default=[], metavar="SLOT:GENERATION")
    args = parser.parse_args()
    period = billing_period(args.month, datetime.now(timezone.utc).date())
    config = Config(ignore_configured_endpoint_urls=True)
    if boto3.client("sts", region_name=REGION, config=config).get_caller_identity()["Account"] != ACCOUNT:
        raise ValueError("wrong account")
    ce = boto3.client("ce", region_name="us-east-1", config=config)
    print(json.dumps(billing(ce, period, args.assignment), indent=2))


if __name__ == "__main__":
    main()
