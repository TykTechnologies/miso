import io
import json
import re
import unittest
import uuid
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import Mock, patch

import bronto_dashboard as d


class BrontoDashboard(unittest.TestCase):
    def setUp(self):
        self.dataset = str(uuid.uuid4())
        self.plan = d.render(self.dataset)

    def test_offline_and_layout(self):
        out = io.StringIO()
        with patch.object(d, "api", side_effect=AssertionError), redirect_stdout(out):
            d.main(["--dataset-id", self.dataset])
        self.assertEqual(self.plan, json.loads(out.getvalue()))
        # Bronto score cards round fractional dollars to zero in the dashboard.
        self.assertTrue(all(p["widget"]["type"] == "table" for p in self.plan["panels"][:4]))
        occupied = set()
        for panel in self.plan["panels"]:
            layout = panel["layout"]
            for x in range(layout["x"], layout["x"] + layout["w"]):
                self.assertIn(x, range(12))
                for y in range(layout["y"], layout["y"] + layout["h"]):
                    self.assertNotIn((x, y), occupied)
                    occupied.add((x, y))

    def test_queries_use_controller_fields(self):
        source = Path(__file__).resolve().parents[2] / "internal/controller/otlp.go"
        fields = set(re.findall(r'\.(?:str|number)\("([a-z_]+)"', source.read_text()))
        seen = set()
        for panel in self.plan["panels"]:
            queries = panel["definition"]["queries"]
            self.assertTrue(1 <= len(queries) <= 6)
            for q in queries:
                self.assertEqual(q["from"], [self.dataset])
                self.assertIn("event_name = 'workstation.", q["where"])
                self.assertIn("origin IS NULL", q["where"])
                self.assertTrue(set(q["groups"] + q["select"]) <= fields)
                if q["name"].endswith("_usd"):
                    self.assertEqual(q["aggregation"], [{"time": "sum"}])
                    seen.add(q["name"])
        self.assertEqual(seen, {"compute_usd", "storage_usd", "cost_usd", "savings_usd"})
        q = d.render(self.dataset, "Attributes:")["panels"][4]["definition"]["queries"][0]
        self.assertEqual(q["groups"], ["Attributes:slot"])
        self.assertIn("Attributes:event_name", q["where"])
        self.assertEqual(q["select"], ["Attributes:compute_usd"])

    def test_no_writes_on_duplicate_or_missing_samples(self):
        for dashboards in [[], [{"name": d.TITLE}]]:
            request = Mock(side_effect=[{"dashboards": dashboards}, {}])
            with self.assertRaises(RuntimeError):
                d.publish(request, self.plan)
            self.assertEqual(request.call_count, 1 if dashboards else 2)
            self.assertEqual(request.call_args_list[0].args, ("GET", "/dashboards"))
            if not dashboards:
                self.assertEqual(request.call_args_list[1].args[:2], ("POST", "/timeseries/search"))

    def test_create_and_verify(self):
        board = {"id": str(uuid.uuid4()), "name": d.TITLE}
        path = "/dashboards/" + board["id"]
        metrics, widgets = [], []

        def request(method, url, data=None):
            if method == "GET":
                return {"dashboards": []} if url == "/dashboards" else board
            if url == "/timeseries/search":
                return {"storage_usd": {"groups_series": [{"value": 0.01}]}}
            if url == "/dashboards":
                return board
            if url == "/metrics/definitions":
                metrics.append(str(uuid.uuid4()))
                return {"id": metrics[-1]}
            if url == "/widgets":
                self.assertEqual(data["sources"], [{"type": "metric", "id": metrics[-1]}])
                widgets.append(str(uuid.uuid4()))
                return {"id": widgets[-1]}
            if url == path + "/widgets":
                self.assertEqual(data["widget_ids"], widgets)
                board["widgets"] = [{"id": w} for w in widgets]
            else:
                self.assertEqual((method, url), ("PATCH", path))
                board.update(data)

        with redirect_stderr(io.StringIO()), redirect_stdout(io.StringIO()):
            d.publish(request, self.plan)
        self.assertEqual(len(widgets), len(self.plan["panels"]))
        self.assertEqual([w["id"] for w in board["layout"]["widget_layouts"]], widgets)

    def test_no_redirect_or_error_body(self):
        with patch.object(d.http.client, "HTTPSConnection") as conn:
            conn.return_value.getresponse.return_value.status = 307
            with self.assertRaisesRegex(RuntimeError, "HTTP 307"):
                d.api("eu", "fixture")("POST", "/dashboards", self.plan["dashboard"])
            conn.assert_called_once_with("api.eu.bronto.io", timeout=25)
            conn.return_value.getresponse.return_value.read.assert_not_called()
