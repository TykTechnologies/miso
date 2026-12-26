import unittest
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from unittest.mock import Mock

import dashboard
import spend


class Reconcile(unittest.TestCase):
    def setUp(self):
        self.seat = dashboard.parse_seat("demo01:i-123456789abcdef01:standard:250:300")
        self.now = datetime(2026, 12, 23, 10, tzinfo=timezone.utc)

    def test_conflict_and_duplicate_do_not_inflate_time(self):
        rows = [
            dict(Minimum=0, Maximum=1, SampleCount=2),
            dict(Minimum=0, Maximum=0, SampleCount=2),
        ]
        totals = spend.seat_usage(rows, self.seat, 4)
        self.assertEqual(totals["extra_samples"], 2)
        self.assertEqual(totals["conflicting_minutes"], 1)
        self.assertEqual(totals["minutes_missing"], 2)
        self.assertAlmostEqual(totals["seat_usd"], 0.00576 + 2 * 29 / 43800)
        self.assertAlmostEqual(totals["avoided_usd"], 0.00576)

    def test_day_boundaries(self):
        cw = Mock()
        cw.get_metric_statistics.return_value = {"Datapoints": []}
        list(spend.buckets(cw, self.now - timedelta(days=7), self.now, "a", "b", "c", "d", ["Sum"]))
        calls = cw.get_metric_statistics.call_args_list
        self.assertEqual(len(calls), 7)
        for a, b in zip(calls, calls[1:]):
            self.assertEqual(a.kwargs["EndTime"], b.kwargs["StartTime"])
        self.assertEqual(calls[-1].kwargs["EndTime"], self.now)

    def test_cost_during_gap_and_missing_nat_direction(self):
        cw, ec2 = Mock(), Mock()
        since = self.now - timedelta(hours=1, minutes=3)
        cw.get_metric_statistics.return_value = {"Datapoints": []}
        ec2.describe_nat_gateways.return_value = {"NatGateways": [
            dict(NatGatewayId="nat", CreateTime=since,
                 Tags=[dict(Key="Name", Value="miso-workstations-foundation-nat")])]}
        volumes = [
            dict(VolumeId=k, Size=s, Throughput=t, CreateTime=since, VolumeType="gp3", Iops=3000)
            for k, s, t in [("r", 128, 250), ("d", 172, 125), ("a", 32, 125), ("b", 16, 125)]]
        ec2.describe_volumes.side_effect = lambda VolumeIds: {
            "Volumes": [v for v in volumes if v["VolumeId"] in VolumeIds]}
        nodes = {k: dict(VpcId="vpc", State=dict(Name="running"), InstanceType=t, LaunchTime=since,
                         BlockDeviceMappings=[dict(Ebs=dict(VolumeId=k))])
                 for k, t in [("a", "t3.small"), ("b", "t3.micro")]}
        nodes[self.seat.instance] = dict(VpcId="vpc", RootDeviceName="r", BlockDeviceMappings=[
            dict(DeviceName=k, Ebs=dict(VolumeId=k)) for k in ("r", "d")])
        args = SimpleNamespace(reconcile=1, controller="a", guard="b", seat=[self.seat])
        totals = spend.report(cw, ec2, args, nodes, self.now)
        self.assertIsNone(totals["nat_processing_usd"])
        self.assertEqual(totals["seats"]["demo01"]["minutes_missing"], 60)
        baseline = 0.0812 + (29 + 48 * 0.08) / 730
        self.assertAlmostEqual(totals["partial_estimate_usd"], baseline)
        self.assertAlmostEqual(totals["if_all_missing_minutes_running_usd"], baseline + 0.3456)
        cw.get_metric_statistics.side_effect = [
            {"Datapoints": []}, {"Datapoints": [{"Sum": 1e9}]}, {"Datapoints": [{"Sum": 2e9}]}]
        totals = spend.report(cw, ec2, args, nodes, self.now)
        self.assertAlmostEqual(totals["partial_estimate_usd"], baseline + 0.135)

        cw.get_metric_statistics.side_effect = [
            {"Datapoints": []}, {"Datapoints": [{"Sum": 1e9}]}, {"Datapoints": []}]
        totals = spend.report(cw, ec2, args, nodes, self.now)
        self.assertEqual(totals["missing_nat_counters"], ["BytesInFromDestination"])
        self.assertAlmostEqual(totals["partial_estimate_usd"], baseline + 0.045)


        cw.get_metric_statistics.side_effect = None
        args.seat = [dashboard.parse_seat(f"demo01:{self.seat.instance}:standard:250")]
        with self.assertRaises(ValueError):
            spend.report(cw, ec2, args, nodes, self.now)
        volumes[0]["Size"] = 500
        nodes[self.seat.instance]["BlockDeviceMappings"].pop()
        totals = spend.report(cw, ec2, args, nodes, self.now)
        self.assertAlmostEqual(totals["partial_estimate_usd"], baseline + 16 / 730)


class Billing(unittest.TestCase):
    def setUp(self):
        self.period = spend.billing_period("2026-12", datetime(2026, 12, 23).date())
        self.ce = Mock()
        self.summary = dict(TimePeriod=self.period, Estimated=True, Total=self.cost("1.25"))

    @staticmethod
    def cost(value):
        return {"UnblendedCost": dict(Unit="USD", Amount=value)}

    def page(self, groups, token=None):
        rows = [
            {"Keys": [spend.STACK_TAG + "$" + stack], "Metrics": self.cost(amount)}
            for stack, amount in groups
        ]
        return dict(ResultsByTime=[dict(TimePeriod=self.period, Estimated=False, Groups=rows)],
                    NextPageToken=token)

    def test_partial_month_and_prior_leap_month(self):
        self.assertEqual(self.period, {"Start": "2026-12-01", "End": "2026-12-24"})
        today = datetime(2026, 12, 31).date()
        self.assertEqual(spend.billing_period("2024-02", today)["End"], "2024-03-01")
        self.assertEqual(spend.billing_period("2026-12", today)["End"], "2027-01-01")
        for invalid in ("2027-01", "2025-13", "2026-2", ""):
            with self.assertRaises(ValueError):
                spend.billing_period(invalid, today)

    def test_paginated_signed_totals_and_unknown_stacks(self):
        self.ce.get_cost_and_usage.side_effect = [
            {"ResultsByTime": [self.summary]},
            self.page([("miso-workstations-a-b-g1", "0.333"), ("miso-workstations-controller", "0.2"),
                       ("miso-workstations-trial", "0.6")], "p2"),
            self.page([("miso-workstations-a-b-g2", "-0.033"), ("", "0.1"),
                       ("miso-workstations-a-b-g3", "0.05")]),
        ]
        result = spend.billing(self.ce, self.period, ["a-b:g1", "a-b:g2", "b:g1"])
        self.assertTrue(result["aws_estimated"])
        self.assertEqual(result["assignments_without_rows"], ["b:g1"])
        self.assertEqual(result["unallocated_detail_usd"], {"no_stack_tag": "0.1", "unknown_stack": "0.05"})
        self.assertEqual(result["by_category_usd"], {
            "seat/a-b": "0.300", "shared": "0.2", "validation": "0.6", "unallocated": "0.15",
        })
        self.assertEqual(result["tagged_usd"], "1.25")
        calls = self.ce.get_cost_and_usage.call_args_list
        self.assertNotIn("GroupBy", calls[0].kwargs)
        self.assertEqual(calls[2].kwargs["NextPageToken"], "p2")
        for call in calls:
            self.assertEqual(call.kwargs["Filter"]["And"], [
                {"Dimensions": {"Key": "LINKED_ACCOUNT", "Values": ["123456789012"]}},
                {"Tags": {"Key": "Project", "Values": ["miso-workstations"]}},
            ])

    def test_untrusted_mapping(self):
        for items in (["a-b:c", "a:b-c"], ["p:g", "p:g"], ["a"], ["*:g"], ["a:g:a"]):
            with self.assertRaises(ValueError):
                spend.billing(self.ce, self.period, items)
        self.ce.get_cost_and_usage.assert_not_called()

    def test_no_data_or_inconsistent_data(self):
        for pages in (
            [self.page([])], [self.page([("", "1.2")])], [self.page([("", "NaN")])],
            [self.page([("", "0.25")], "x"), self.page([("", "1")])],
            [self.page([], "x"), self.page([], "x")],
        ):
            self.ce.get_cost_and_usage.side_effect = [{"ResultsByTime": [self.summary]}, *pages]
            with self.assertRaises(ValueError):
                spend.billing(self.ce, self.period, [])
        with self.assertRaises(ValueError):
            spend.usd({"UnblendedCost": {"Unit": "EUR", "Amount": "1.25"}})

    def test_period_or_estimate_flag_changes(self):
        for override in ({"Estimated": "false"}, {"TimePeriod": {"Start": "2026-11-01"}}):
            page = self.page([("", "1.25")])
            page["ResultsByTime"][0].update(override)
            self.ce.get_cost_and_usage.side_effect = [{"ResultsByTime": [self.summary]}, page]
            with self.assertRaises(ValueError):
                spend.billing(self.ce, self.period, [])

    def test_truncated_control(self):
        self.ce.get_cost_and_usage.return_value = {"ResultsByTime": [self.summary], "NextPageToken": "t"}
        with self.assertRaisesRegex(ValueError, "incomplete"):
            spend.billing(self.ce, self.period, [])

    def test_wrong_account_stops_before_billing(self):
        from unittest.mock import patch

        with patch("boto3.client") as client, patch(
            "sys.argv", ["spend.py", "--month", "2024-01"]
        ):
            client.return_value.get_caller_identity.return_value = {"Account": "111111111111"}
            with self.assertRaisesRegex(ValueError, "wrong account"):
                spend.main()
        self.assertEqual([call.args[0] for call in client.call_args_list], ["sts"])
