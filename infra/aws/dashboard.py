"""Render the pilot CloudWatch dashboard offline. Use --verify for read-only checks or --publish to install."""

import argparse
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

ACCOUNT = "123456789012"
REGION = "us-east-2"
NS = "Miso/Workstations"
NAME = "Miso-Workstations-Pilot"
HEADER = "## Miso developer workstations"
INSTANCE = r"i-[a-f0-9]{17}"
MAX_SEATS = 59  # Guest addresses .132 through .190 in the workstation /26.
# Keep legends readable and monthly widgets at most 13 grid units tall.
# Each 32-day query then covers at most 60 metric and expression rows.
PANEL_SEATS = 10
# Ohio on-demand Linux, dedicated gp3 storage. Review prices before expanding.
PROFILES = {
    "standard": ("m6a.2xlarge", 0.3456),
    "memory": ("r7i.2xlarge", 0.5292),
    "large": ("m6a.4xlarge", 0.6912),
}


@dataclass(frozen=True)
class Seat:
    slot: str
    instance: str
    size: str
    throughput: int = 125
    storage_gib: int = 500

    @property
    def hourly(self):
        return PROFILES[self.size][1]

    @property
    def storage(self):
        return self.storage_gib * 0.08 + (self.throughput - 125) * 0.04


def parse_seat(value):
    parts = value.split(":")
    if (
        len(parts) not in (3, 4, 5)
        or not re.fullmatch("[a-z0-9][a-z0-9-]{0,23}", parts[0])
        or not re.fullmatch(INSTANCE, parts[1])
        or parts[2] not in PROFILES
        or (len(parts) == 5 and parts[4] not in ["300", "500"])
        or (len(parts) >= 4 and parts[3] not in ["125", "250", "500"])
    ):
        raise argparse.ArgumentTypeError("expected opaque-slot:i-…:standard|memory|large[:125|250|500[:300|500]]")
    return Seat(*parts[:3], int(parts[3]) if len(parts) >= 4 else 125, int(parts[4]) if len(parts) == 5 else 500)


def monthly(seats, field):
    # Use the same math for GetMetricData and the live dashboard. MONTH/YEAR
    # return non-sparse UTC timestamps. A year offset handles December/January.
    rows = []
    for i, s in enumerate(seats):
        for prefix, stat in [("r", "Sum"), ("n", "SampleCount")]:
            rows.append(
                [NS, "Running", "Slot", s.slot, {"id": f"{prefix}{i}", "stat": stat, "visible": False}]
            )
        definitions = {
            "cal": f"12*YEAR(n{i})+MONTH(n{i})",
            "obs": f"TIME_SERIES(SUM(IF(cal{i}==MAX(cal{i}),n{i},0))/60)",
            "run": f"TIME_SERIES(SUM(IF(cal{i}==MAX(cal{i}),r{i},0))/60)",
        }
        for name, expression in definitions.items():
            rows.append([{"id": f"{name}{i}", "expression": expression, "visible": False}])
        value = {
            "hours": f"run{i}",
            "sampled": f"obs{i}",
            "cost": f"run{i}*{s.hourly}+obs{i}*{s.storage}/730",
            "saving": f"(obs{i}-run{i})*{s.hourly}",
        }[field]
        rows.append([{"id": f"{field}{i}", "expression": f"IF(obs{i}>0,{value})", "label": s.slot}])
    return rows


def render(seats, controller, guard):
    if not 1 <= len(seats) <= MAX_SEATS:
        raise ValueError(f"expected 1 to {MAX_SEATS} seats")
    widgets = []
    y = 0
    for start in range(0, len(seats), PANEL_SEATS):
        group = seats[start : start + PANEL_SEATS]
        label = ""
        if len(seats) > PANEL_SEATS:
            label = f" · seats {start + 1}–{start + len(group)}"
        y = render_group(widgets, y, group, label, controller, guard)
    return {"start": "-PT6H", "periodOverride": "inherit", "widgets": widgets}


def render_group(widgets, y, seats, label, controller, guard):
    def text(body, height):
        nonlocal y
        widgets.append(
            {"type": "text", "x": 0, "y": y, "width": 24, "height": height, "properties": {"markdown": body}}
        )
        y += height

    def row(panels, height, *, suffix=label, **options):
        nonlocal y
        width = 24 // len(panels)
        for x, (title, metrics) in enumerate(panels):
            props = {
                "region": REGION,
                "title": title + suffix,
                "metrics": metrics,
                "period": 60,
                "view": "timeSeries",
                "stat": "Average",
                **options,
            }
            widgets.append(
                {
                    "type": "metric",
                    "x": x * width,
                    "y": y,
                    "width": width,
                    "height": height,
                    "properties": props,
                }
            )
        y += height

    def custom(metric):
        return [[NS, metric, "Slot", s.slot, {"label": s.slot}] for s in seats]

    def native(metric, fleet):
        return [["AWS/EC2", metric, "InstanceId", instance, {"label": label}] for label, instance in fleet]

    if y == 0:
        text(
            HEADER + "\nManaged by `infra/aws/dashboard.py`. Opaque slots identify assignments. "
            "Gaps mean unknown. Check controller and proxy health before interpreting quiet periods.",
            2,
        )
        shared = [("Controller", controller), ("Egress proxy", guard)]
        row(
            [
                ("Shared EC2 status check failures", native("StatusCheckFailed", shared)),
                ("Shared CPU %", native("CPUUtilization", shared)),
            ],
            5,
            suffix="",
            stat="Maximum",
            period=300,
        )
    binary = {"left": {"min": 0, "max": 1, "showUnits": False}}
    row(
        [
            ("Running", custom("Running")),
            ("Hibernated · provisional", custom("Hibernated")),
            ("Guest reachable", custom("GuestReachable")),
        ],
        5,
        yAxis=binary,
        stat="Maximum",
    )

    text(
        "### Month to date · UTC\nEach minute sample covers one minute. Compare sampled hours with elapsed hours. "
        "Cost includes observed compute and configured gp3 storage prorated over 730 hours. Savings compare with always-on compute. "
        "Shared resources, network, snapshots, discounts and monitoring are excluded.",
        3,
    )
    row(
        [
            (label, monthly(seats, key))
            for label, key in [
                ("Running hours", "hours"),
                ("Sampled hours", "sampled"),
                ("Estimated cost · USD", "cost"),
                ("Estimated savings · USD", "saving"),
            ]
        ],
        3 + len(seats),
        view="singleValue",
        sparkline=False,
        start="-P32D",
        period=3600,
    )
    fleet = [(s.slot, s.instance) for s in seats]
    pct = {"left": {"min": 0, "max": 100}}
    row(
        [
            ("CPU % · EC2", native("CPUUtilization", fleet)),
            ("Memory %", custom("MemoryPercent")),
            ("Data disk %", custom("DataDiskPercent")),
        ],
        6,
        yAxis=pct,
        period=300,
    )

    text(
        "### Why a workstation is awake\n"
        "0 unknown · 1 idle · 2 grace · 3 eligible · 4 hold · 5 SSH · 6 job · 7 attaching · "
        "8 wake grace · 9 user process · 10 container · 11 CPU busy · 12 committed · 13 sensor or recovery block · 14 high memory use · 15 hibernation file unavailable",
        2,
    )
    row(
        [("Awake reason · numeric code", custom("AwakeReason"))],
        5,
        stat="Maximum",
        yAxis={"left": {"min": 0, "max": 15, "showUnits": False}},
    )
    row(
        [
            ("Successful hibernations", custom("HibernateSuccess")),
            ("Failed hibernations", custom("HibernateFailure")),
            ("Cold starts after sleep", custom("ColdFallback")),
        ],
        5,
        stat="Sum",
        period=300,
    )
    row(
        [
            ("Wake to guest ready · seconds", custom("ResumeSeconds")),
            ("Wake to SSH transport · seconds", custom("SSHReadySeconds")),
            ("Failed EC2 status checks", native("StatusCheckFailed", fleet)),
        ],
        5,
        stat="Maximum",
        period=300,
    )
    return y


def queries(rows):
    result = []
    for row in rows:
        options = row[-1]
        obj = {"Id": options["id"], "ReturnData": options.get("visible", True)}
        if "expression" in options:
            obj["Expression"] = options["expression"]
        else:
            obj["MetricStat"] = {
                "Stat": options["stat"],
                "Period": 3600,
                "Metric": {
                    "Namespace": row[0],
                    "MetricName": row[1],
                    "Dimensions": [{"Name": row[2], "Value": row[3]}],
                },
            }
        result.append(obj)
    return result


def verify_ids(ec2, args):
    expected = {args.controller: "controller", args.guard: "guard"}
    expected.update({s.instance: "managed" for s in args.seat})
    results = ec2.describe_instances(InstanceIds=list(expected))
    nodes = {n["InstanceId"]: n for r in results["Reservations"] for n in r["Instances"]}
    if nodes.keys() != expected.keys():
        raise ValueError("incomplete pilot inventory")
    for key, node in nodes.items():
        tags = {t["Key"]: t["Value"] for t in node["Tags"]}
        if tags.get("Project") != "miso-workstations" or tags.get("MisoWorkstation") != expected[key]:
            raise ValueError("invalid pilot tags")
        for seat in args.seat:
            if seat.instance != key:
                continue
            if tags.get("MisoSlot") != seat.slot or node["InstanceType"] != PROFILES[seat.size][0]:
                raise ValueError("slot or size mismatch")
            (root,) = [
                d["Ebs"]["VolumeId"]
                for d in node["BlockDeviceMappings"]
                if d["DeviceName"] == node["RootDeviceName"]
            ]
            (disk,) = ec2.describe_volumes(VolumeIds=[root])["Volumes"]
            if (disk["Throughput"] != seat.throughput or disk["VolumeType"] != "gp3"
                    or (disk["Size"], len(node["BlockDeviceMappings"])) != (
                        (500, 1) if seat.storage_gib == 500 else (128, 2))):
                raise ValueError("check root volume capacity or throughput")
    return nodes


def verify_monthly(cw, body, now):
    # Check exactly the expressions in each widget. IDs are local to that
    # widget, so identify the returned values by the operator's slot labels.
    for widget in body["widgets"]:
        props = widget["properties"]
        if props.get("view") != "singleValue":
            continue
        rows = props["metrics"]
        labels = {row[-1]["id"]: row[-1]["label"] for row in rows if row[-1].get("visible", True)}
        response = cw.get_metric_data(
            MetricDataQueries=queries(rows), StartTime=now - timedelta(days=32), EndTime=now
        )
        results = response["MetricDataResults"]
        if (
            response.get("Messages")
            or response.get("NextToken")
            or len(results) != len(labels)
            or {r["Id"] for r in results} != labels.keys()
            or any(r["StatusCode"] != "Complete" or r.get("Messages") for r in results)
        ):
            raise ValueError(f"check CloudWatch {props['title']} expression results")
        print(
            props["title"],
            {labels[r["Id"]]: round(r["Values"][0], 3) if r["Values"] else None for r in results},
        )


def dashboard_json(body):
    # Use the same compact representation offline and when publishing.
    return json.dumps(body, separators=(",", ":"))


def apply(args, body):
    import boto3
    from botocore.config import Config

    cfg = Config(region_name=REGION, ignore_configured_endpoint_urls=True)
    if boto3.client("sts", config=cfg).get_caller_identity()["Account"] != ACCOUNT:
        raise ValueError("wrong account")
    ec2 = boto3.client("ec2", config=cfg)
    nodes = verify_ids(ec2, args)
    cw = boto3.client("cloudwatch", config=cfg)
    now = datetime.now(UTC)
    if args.reconcile:
        from spend import report

        print(json.dumps(report(cw, ec2, args, nodes, now), indent=2))
        return
    verify_monthly(cw, body, now)
    if not args.publish:
        return
    try:
        old = json.loads(cw.get_dashboard(DashboardName=NAME)["DashboardBody"])
    except (cw.exceptions.ResourceNotFound, cw.exceptions.DashboardNotFoundError):
        pass
    else:
        if not old["widgets"][0]["properties"]["markdown"].startswith(
            HEADER + "\nManaged by `infra/aws/dashboard.py`"
        ):
            raise ValueError("refusing to overwrite an unmanaged dashboard")
    result = cw.put_dashboard(DashboardName=NAME, DashboardBody=dashboard_json(body))
    if result.get("DashboardValidationMessages"):
        raise ValueError(result["DashboardValidationMessages"])
    stored = json.loads(cw.get_dashboard(DashboardName=NAME)["DashboardBody"])
    if stored != body:
        raise ValueError("dashboard readback differs")
    print(
        f"https://{REGION}.console.aws.amazon.com/cloudwatch/home?region={REGION}#dashboards/dashboard/{NAME}"
    )


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument(
        "--seat", required=True, type=parse_seat, action="append", metavar="SLOT:ID:SIZE[:THROUGHPUT]"
    )
    p.add_argument("--controller", required=True)
    p.add_argument("--guard", required=True)
    action = p.add_mutually_exclusive_group()
    action.add_argument("--publish", action="store_true", help="Verify expressions, then install or update")
    action.add_argument(
        "--verify", action="store_true", help="Read-only check of instance IDs and metric math"
    )
    action.add_argument(
        "--reconcile",
        type=int,
        choices=range(1, 8),
        metavar="DAYS",
        help="Read-only check of 1 to 7 days of usage and shared infrastructure costs",
    )
    args = p.parse_args()
    ids = [args.controller, args.guard] + [s.instance for s in args.seat]
    if (
        len(args.seat) > MAX_SEATS
        or any(not re.fullmatch(INSTANCE, i) for i in ids)
        or len(set(ids)) != len(ids)
        or len({s.slot for s in args.seat}) != len(args.seat)
    ):
        p.error(f"expected 1 to {MAX_SEATS} distinct slots and valid unique EC2 instance IDs")
    body = render(args.seat, args.controller, args.guard)
    if args.publish or args.verify or args.reconcile:
        apply(args, body)
    else:
        print(dashboard_json(body))


if __name__ == "__main__":
    main()
