"""Render a workstation dashboard offline, or create it once in Bronto.

Offline: python3 infra/aws/bronto_dashboard.py > dashboard.json
Check:   add --region eu --dataset-id <log dataset UUID> --prefix Log: --check
Create:  replace --check with --publish. Live modes read BRONTO_API_KEY.

Use a temporary publisher key separate from the controller ingestion key.
Check needs dataset query access. Publish also needs dashboard read/create/edit
and widget and metric definition creation. No deletes or edits to existing
dashboards. If a write fails, inspect the printed IDs before intervening.

API: https://docs.bronto.io/api-reference/dashboards/create-a-dashboard
     https://docs.bronto.io/api-reference/widgets/create-a-widget
     https://docs.bronto.io/api-reference/timeseries/run-an-ad-hoc-timeseries-query
"""

import argparse
import http.client
import json
import os
import re
import sys
import uuid

TITLE = "Miso developer workstations | Usage, estimated costs and reliability"
ESTIMATE = (
    "Estimated USD over observed minutes only. Ohio on-demand Linux and configured gp3 storage. "
    "Gaps undercount, duplicate samples inflate totals. Excludes shared services, backups, "
    "traffic, discounts, taxes and credits. Compare with AWS billing."
)


def render(dataset, prefix=""):
    panels = []

    def query(field, agg="sum", groups=("slot",), *, events=(), unit=None):
        kind = "event" if events else "sample"
        where = f"{prefix}event_name = 'workstation.{kind}' AND {prefix}{field} IS NOT NULL"
        # Bronto can index a historical upload at its arrival time. Never charge
        # those minutes to the live window or create a false burst of activity.
        where += f" AND {prefix}origin IS NULL"
        if events:
            names = ", ".join(f"'{event}'" for event in events)
            where += f" AND {prefix}metric IN ({names})"
        q = {
            "name": field,
            "from": [dataset],
            "where": where,
            "select": [prefix + field],
            "groups": [prefix + g for g in groups],
            "aggregation": [{"time": agg}],
        }
        if unit:
            q["unit_config"] = {"type": "percentage", "input": unit}
        return q

    def panel(title, kind, description, *queries):
        n = len(panels)
        # Four totals, then two charts per row. Bind real widget IDs only on creation.
        box = (n * 3, 0, 3, 3) if n < 4 else (6 * (n % 2), 3 + 6 * ((n - 4) // 2), 6, 6)
        panels.append(
            {
                "definition": {"name": "Workstations | " + title, "queries": list(queries)},
                "widget": {"name": title, "type": kind, "description": description},
                "layout": dict(zip(("x", "y", "w", "h"), box)),
            }
        )

    for field, title, note in [
        ("cost_usd", "Estimated seat spend · USD", "Compute and both disks. "),
        ("compute_usd", "Compute · USD", "Running and stopping minutes. "),
        ("storage_usd", "Storage · USD", "Includes stopped machines and configured throughput. "),
        ("savings_usd", "Compute avoided · USD", "Compared with always-on compute for the same seats. "),
    ]:
        panel(title, "table", note + ESTIMATE, query(field, groups=()))

    panel(
        "Estimated USD by seat",
        "table",
        ESTIMATE,
        *[query(k) for k in ("compute_usd", "storage_usd", "cost_usd", "savings_usd")],
    )
    panel(
        "Running and observed hours by seat",
        "table",
        "Compare observed hours with the selected window. Unobserved minutes do not count as savings.",
        query("running_hours"),
        query("observed_hours"),
    )
    panel("Estimated cost by seat · USD per interval", "bar", ESTIMATE, query("cost_usd"))
    panel("Compute avoided by seat · USD per interval", "bar", ESTIMATE, query("savings_usd"))
    panel(
        "Running share by seat",
        "line",
        "Fraction of observed minutes running or stopping.",
        query("running", "avg", unit="fraction"),
    )
    panel(
        "Power samples by seat and state",
        "bar",
        "One sample per minute per seat. Pending and unknown states carry no cost estimate.",
        query("minute_utc", "count", ("slot", "power")),
    )
    panel(
        "What kept each seat awake",
        "bar",
        "Minutes by reported reason, including idle and grace periods.",
        query("awake_reason", "count", ("slot", "awake_reason")),
    )
    panel(
        "Peak sessions and jobs by seat",
        "line",
        "Maximum concurrent sessions and jobs in each interval.",
        query("sessions", "max"),
        query("jobs", "max"),
    )
    panel(
        "Average CPU use by seat", "line", "Ready guests only.", query("cpu_percent", "avg", unit="percent")
    )
    panel(
        "Peak memory and data disk use by seat",
        "line",
        "Ready guests only. Disk measures /data, which shares root space on single-volume machines.",
        query("memory_percent", "max", unit="percent"),
        query("data_disk_percent", "max", unit="percent"),
    )
    panel(
        "Guest reachability by seat",
        "line",
        "Share of successful guest checks. Sleeping machines do not count as unreachable.",
        query("guest_reachable", "avg", unit="fraction"),
    )
    panel(
        "Wake outcomes by seat",
        "bar",
        "Results after a tracked sleep. Cold fallback is a subset of failures. Do not add them together.",
        query(
            "value",
            "sum",
            ("slot", "metric"),
            events=("HibernateSuccess", "HibernateFailure", "ColdFallback"),
        ),
    )
    panel(
        "Wake to ready by seat · p95 seconds",
        "line",
        "From wake request to a ready guest.",
        query("value", "p95", events=("ResumeSeconds",)),
    )
    panel(
        "Wake to SSH by seat · p95 seconds",
        "line",
        "Time from wake request until the SSH connection is ready.",
        query("value", "p95", events=("SSHReadySeconds",)),
    )
    return {"dashboard": {"name": TITLE}, "panels": panels}


def api(region, key):
    if region not in ("eu", "us") or not key or not key.isascii() or not key.isprintable():
        raise ValueError("Provide a valid region and BRONTO_API_KEY")
    host = f"api.{region}.bronto.io"

    def request(method, path, data=None):
        conn = http.client.HTTPSConnection(host, timeout=25)
        try:
            body = None if data is None else json.dumps(data).encode()
            conn.request(method, path, body, {"X-BRONTO-API-KEY": key, "Content-Type": "application/json", "User-Agent": "miso/1.0"})
            resp = conn.getresponse()
            # Never redirect, echo a response body or retry an ambiguous mutation.
            if resp.status not in (200, 201, 204):
                raise RuntimeError(f"{method} {path} returned HTTP {resp.status}")
            raw = resp.read()
            return json.loads(raw) if raw else {}
        finally:
            conn.close()

    return request


def check(request, plan):
    # This grouped query tests the field mapping and positive storage charge even
    # with all seats asleep. No need to generate a wake or failure for validation.
    queries = plan["panels"][4]["definition"]["queries"]
    result = request(
        "POST", "/timeseries/search", {"time_range": {"natural": "Last 1 hour"}, "queries": queries}
    )
    groups = result.get("storage_usd", {}).get("groups_series", [])
    if not any((g.get("value") or 0) > 0 for g in groups):
        raise RuntimeError(
            "No recent per-seat storage estimates. Verify the dataset, attribute prefix and ingestion."
        )
    print(f"Found recent storage estimates for {len(groups)} seat groups.", file=sys.stderr)


def publish(request, plan):
    dashboards = request("GET", "/dashboards")["dashboards"]
    if any(d["name"] == TITLE for d in dashboards):
        raise RuntimeError("Dashboard already exists. No changes made.")
    check(request, plan)

    def create(path, data):
        rid = str(uuid.UUID(request("POST", path, data)["id"]))
        print(f"Created {path} {rid}", file=sys.stderr, flush=True)
        return rid

    path = "/dashboards/" + create("/dashboards", plan["dashboard"])
    layout = []
    for panel in plan["panels"]:
        mid = create("/metrics/definitions", panel["definition"])
        wid = create("/widgets", {**panel["widget"], "sources": [{"type": "metric", "id": mid}]})
        layout.append({**panel["layout"], "id": wid})
    ids = [item["id"] for item in layout]
    request("POST", path + "/widgets", {"widget_ids": ids})
    request("PATCH", path, {"layout": {"widget_layouts": layout}})
    current = request("GET", path)
    if current["name"] != TITLE or {w["id"] for w in current["widgets"]} != set(ids):
        raise RuntimeError("Dashboard widgets differ on readback")
    if {w["id"]: w for w in current["layout"]["widget_layouts"]} != {w["id"]: w for w in layout}:
        raise RuntimeError("Dashboard layout differs on readback")
    print(f"Verified {len(ids)} panels on dashboard {path.split('/')[-1]}")


def main(argv=None):
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--region", choices=("eu", "us"))
    parser.add_argument("--dataset-id", type=uuid.UUID)
    parser.add_argument("--prefix", default="", help="OTLP field prefix. For example, Log: for log fields.")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true", help="Query recent costs without saving anything")
    mode.add_argument("--publish", action="store_true", help="Check, create and verify a new dashboard")
    mode.add_argument("--dry-run", action="store_true", help="Render offline, the default")
    args = parser.parse_args(argv)
    if args.prefix and not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,40}[:.]", args.prefix):
        parser.error("invalid attribute prefix")
    if (args.publish or args.check) and not (args.region and args.dataset_id and args.dataset_id.int):
        parser.error("live modes require --region and --dataset-id")
    plan = render(str(args.dataset_id or uuid.UUID(int=0)), args.prefix)
    if not (args.publish or args.check):
        print(json.dumps(plan, indent=2, ensure_ascii=False))
        return
    request = api(args.region, os.getenv("BRONTO_API_KEY"))
    (publish if args.publish else check)(request, plan)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, KeyError, OSError, http.client.HTTPException) as exc:
        sys.exit(
            str(exc)
            if isinstance(exc, RuntimeError)
            else f"Publisher stopped ({type(exc).__name__}). Check configuration and published IDs."
        )
