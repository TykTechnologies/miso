import json
import re
import unittest
from argparse import ArgumentTypeError
from collections import Counter
from datetime import UTC, datetime, timedelta
from io import StringIO
from pathlib import Path
from unittest.mock import Mock, patch

import dashboard as d


class Dashboard(unittest.TestCase):
    def setUp(self):
        self.seats = [d.parse_seat(f"seat{n}:i-{n:017d}:standard") for n in range(1, 6)]
        self.body = d.render(self.seats, "i-11111111111111111", "i-22222222222222222")

    def test_costs(self):
        s = self.seats[0]
        self.assertEqual(s.storage, 40)
        self.assertAlmostEqual(s.hourly * 220 + s.storage, 116.032)
        self.assertEqual(d.parse_seat(f"test:{s.instance}:memory:500").storage, 55)
        self.assertEqual(d.parse_seat(f"test:{s.instance}:memory:125:300").storage, 24)
        self.assertEqual(d.parse_seat(f"test:{s.instance}:large").hourly, 2 * s.hourly)
        for invalid in [
            f"user@example.org:{s.instance}:standard",
            "slot:i-123:standard",
            f"test:{s.instance}:standard:750",
            f"test:{s.instance}:oversize",
        ]:
            with self.assertRaises(ArgumentTypeError):
                d.parse_seat(invalid)

    def test_metric_contract(self):
        metric_names = set()
        for w in self.body["widgets"]:
            for m in w["properties"].get("metrics", []):
                if m[0] == d.NS:
                    metric_names.add(m[1])
                    self.assertEqual(m[2], "Slot")
                    self.assertIn(m[3], [s.slot for s in self.seats])
        source = Path(__file__).resolve().parents[2] / "internal" / "controller"
        controller = "\n".join(f.read_text() for f in source.glob("*.go") if not f.name.endswith("_test.go"))
        defaults = (source.parent / "deployment" / "defaults.go").read_text()
        tag_prefix = re.search(r'^\s*TagPrefix\s*=\s*"([^"]+)"', defaults, re.MULTILINE)
        self.assertIsNotNone(tag_prefix)
        self.assertEqual(d.NS, tag_prefix[1] + "/Workstations")
        self.assertIn('deployment.TagPrefix+"/Workstations"', controller.replace(" ", ""))
        self.assertEqual(len(metric_names), 11)
        for metric in metric_names:
            self.assertIn(f'"{metric}"', controller)

    def test_calendar_rollover_and_request_shape(self):
        for field in ("cost", "saving", "hours", "sampled"):
            queries = d.queries(d.monthly(self.seats, field))
            self.assertEqual(len({q["Id"] for q in queries}), len(queries))
            self.assertEqual(sum(q["ReturnData"] for q in queries), len(self.seats))
            self.assertIn("12*YEAR(n0)+MONTH(n0)", json.dumps(queries))
            self.assertIn("MAX(cal0)", json.dumps(queries))
            self.assertIn("IF(obs0>0,", json.dumps(queries))
            self.assertEqual(queries[1]["MetricStat"]["Stat"], "SampleCount")

    def fleet(self, count):
        return [d.parse_seat(f"seat{n:020d}:i-{n:017d}:memory:500") for n in range(count)]

    def test_fleet_layout_and_coverage(self):
        for count in (1, 10, 11, 20, 59):
            with self.subTest(count=count):
                seats = self.fleet(count)
                body = d.render(seats, "controller", "guard")
                self.assertLessEqual(len(d.dashboard_json(body).encode()), 256 * 1024)
                self.assertLessEqual(len(body["widgets"]), 500)
                occupied = set()
                monthly, running, status = Counter(), [], []
                for w in body["widgets"]:
                    self.assertIn(w["height"], range(1, 14))
                    self.assertGreaterEqual(w["y"], 0)
                    for x in range(w["x"], w["x"] + w["width"]):
                        self.assertIn(x, range(24))
                        for y in range(w["y"], w["y"] + w["height"]):
                            self.assertNotIn((x, y), occupied)
                            occupied.add((x, y))
                    props = w["properties"]
                    rows = props.get("metrics", [])
                    self.assertLessEqual(len(rows), 500)
                    if props.get("view") == "singleValue":
                        qs = d.queries(rows)
                        self.assertLessEqual(len(qs) * (32 * 24 + 1), 100800)
                        self.assertEqual(len({q["Id"] for q in qs}), len(qs))
                        labels = [r[-1]["label"] for r in rows if r[-1].get("visible", True)]
                        self.assertEqual(w["height"], 3 + len(labels))
                        self.assertEqual(
                            labels, [r[3] for r in rows if len(r) > 1 and r[-1]["stat"] == "Sum"]
                        )
                        monthly.update(labels)
                    else:
                        running.extend(r[3] for r in rows if r[1] == "Running")
                        status.extend(r[3] for r in rows if r[1] == "StatusCheckFailed")
                self.assertEqual(running, [s.slot for s in seats])
                self.assertEqual(monthly, Counter({s.slot: 4 for s in seats}))
                self.assertCountEqual(status, ["controller", "guard"] + [s.instance for s in seats])

    def test_cli_seat_limit_and_duplicates(self):
        seats = self.fleet(59)
        args = ["dashboard.py", "--controller", "i-11111111111111111", "--guard", "i-22222222222222222"]
        for seat in seats:
            args.extend(["--seat", f"{seat.slot}:{seat.instance}:memory:500"])
        with patch("sys.argv", args), patch("sys.stdout", new_callable=StringIO) as output:
            d.main()
            self.assertEqual(json.loads(output.getvalue()), d.render(seats, args[2], args[4]))
        for invalid in (
            args + ["--seat", "extra:i-33333333333333333:standard"],
            args[:-1] + [f"{seats[0].slot}:{seats[-1].instance}:standard"],
            args[:-1] + [f"extra:{seats[0].instance}:standard"],
        ):
            with patch("sys.argv", invalid), patch("sys.stderr", StringIO()), self.assertRaises(SystemExit):
                d.main()

    def test_verification_checks_every_widget(self):
        cw = Mock()
        body = d.render(self.fleet(59), "controller", "guard")
        now = datetime.now(UTC)

        def reply(MetricDataQueries, **kwargs):
            return {
                "MetricDataResults": [
                    {"Id": q["Id"], "StatusCode": "Complete", "Values": []}
                    for q in MetricDataQueries
                    if q["ReturnData"]
                ]
            }

        cw.get_metric_data.side_effect = reply
        with patch("sys.stdout", StringIO()):
            d.verify_monthly(cw, body, now)
        expected = [
            d.queries(w["properties"]["metrics"])
            for w in body["widgets"]
            if w["properties"].get("view") == "singleValue"
        ]
        self.assertEqual([c.kwargs["MetricDataQueries"] for c in cw.get_metric_data.call_args_list], expected)
        self.assertEqual(len(expected), 24)
        cw.get_metric_data.side_effect = None
        cw.get_metric_data.return_value = {"MetricDataResults": []}
        with self.assertRaises(ValueError):
            d.verify_monthly(cw, body, now)

    def test_cloudwatch_request_schema(self):
        try:
            from botocore.loaders import Loader
            from botocore.model import ServiceModel
            from botocore.validate import validate_parameters
        except ImportError:
            self.skipTest("install boto3 for offline SDK schema validation")
        schema = ServiceModel(Loader().load_service_model("cloudwatch", "service-2"))
        now = datetime.now(UTC)
        body = d.render(self.fleet(59), "i-11111111111111111", "i-22222222222222222")
        for widget in body["widgets"]:
            props = widget["properties"]
            if props.get("view") != "singleValue":
                continue
            validate_parameters(
                {
                    "MetricDataQueries": d.queries(props["metrics"]),
                    "StartTime": now - timedelta(days=32),
                    "EndTime": now,
                },
                schema.operation_model("GetMetricData").input_shape,
            )
        validate_parameters(
            {"DashboardBody": d.dashboard_json(body), "DashboardName": d.NAME},
            schema.operation_model("PutDashboard").input_shape,
        )


if __name__ == "__main__":
    unittest.main()
