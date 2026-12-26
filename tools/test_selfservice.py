"""Provisioner contract tests with disposable keys and an in-memory AWS boundary."""

import fcntl
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import enroll
import pilot
import selfservice as worker
import team_templates


class ProvisionerTest(unittest.TestCase):
    def setUp(self):
        self.enterContext(patch.object(worker, "ORIGINAL_INSTANCE", "i-aaaaaaaaaaaaaaaaa"))
        self.enterContext(patch.object(worker, "ISOLATED_INSTANCE", "i-bbbbbbbbbbbbbbbbb"))
        tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.root, self.requests, self.ready = (
            tmp / p for p in ("state", "requests", "ready")
        )
        for d in (self.root, self.requests, self.ready):
            d.mkdir(mode=0o700)
        enroll.device(tmp)
        self.old = {
            "Slot": "pilot01",
            "Generation": "g1",
            "IP": "10.90.40.132",
            "Login": "one@example.org",
            "UserID": 1,
            "Size": "standard",
            "Node": "n1",
            "Owner": "first",
        }
        enroll.prepare(tmp, self.old, enroll.read_object(tmp / "public.json"), None)
        self.old["Instance"] = "i-" + "1" * 17
        self.base = {
            "Tailnet": "tailnet-id",
            "ControllerIP": "10.90.40.36",
            "Seats": [self.old],
        }
        self.pool = {"Slot": "pilot02", "Generation": "g1", "IP": "10.90.40.133"}
        self.cfg = {
            "account": pilot.ACCOUNT,
            "tailnet": "tailnet-id",
            "domain": "example.org",
            "image": "ami-" + "3" * 17,
            "controller_generation": "c1",
            "controller_instance": "i-" + "4" * 17,
            "pool": [self.pool],
            "monthly_cap_usd": 750,
            "worker_exchange_monthly_usd": 25,
        }
        enroll.save(
            self.root / "controller-pins.json",
            enroll.read_object(tmp / "controller-pins.json"),
        )
        enroll.save(
            self.root / "config_json", dict(self.base, Enrollment={"Pool": [self.pool]})
        )
        self.policy = self.root / "provisioner.json"
        enroll.save(self.policy, self.cfg)
        client = tmp / "mac"
        client.mkdir()
        enroll.device(client)
        self.request = {
            "seat": dict(
                self.pool,
                Login="two@example.org",
                UserID=2,
                Node="n2",
                Owner="f" * 32,
                Size="standard",
            ),
            "tailnet": "tailnet-id",
            "device": enroll.read_object(client / "public.json"),
        }
        self.req = self.requests / "pilot02.json"
        self.lease = self.requests / "pilot02.lease"
        self.result = self.ready / "pilot02.json"
        worker.publish(self.req, self.request, shared=True)
        worker.publish(self.lease, int(time.time()), shared=True)
        self.cf, self.sm, self.ec2, self.sts = (Mock() for _ in range(4))
        deps = {
            "cloudformation": self.cf,
            "secretsmanager": self.sm,
            "ec2": self.ec2,
            "sts": self.sts,
        }
        self.enterContext(patch.object(pilot, "connect", side_effect=deps.__getitem__))
        self.enterContext(
            patch.multiple(pilot, cf=self.cf, sm=self.sm, ec2=self.ec2, create=True)
        )
        self.sts.get_caller_identity.return_value = {"Account": pilot.ACCOUNT}
        self.ec2.describe_images.return_value = {
            "Images": [
                {
                    "Public": False,
                    "State": "available",
                    "RootDeviceName": "/dev/xvda",
                    "BlockDeviceMappings": [{"DeviceName": "/dev/xvda", "Ebs": {
                        "Encrypted": True, "VolumeSize": 500, "VolumeType": "gp3", "SnapshotId": "snap-test",
                    }}],
                    "Tags": pilot.tags(
                        {"MisoWorkstation": "image", "MisoImageState": "tested", "MisoDiskLayout": "root-500-v1"}
                    ),
                }
            ]
        }
        self.occupied = [
            {
                "InstanceId": self.old["Instance"],
                "Tags": pilot.tags(
                    {
                        "MisoWorkstation": "managed",
                        "MisoSlot": "pilot01",
                        "MisoOwner": "first",
                    }
                ),
            }
        ]
        self.ec2.get_paginator.return_value.paginate.return_value = [
            {"Reservations": [{"Instances": self.occupied}]}
        ]
        self.sm.create_secret.return_value = {"ARN": "test-only-arn"}
        self.instances = [self.old["Instance"], "i-" + "2" * 17]
        self.arn = enroll.seat_arns([self.old])
        self.controller = {
            "StackId": "ctrl-id",
            "StackName": pilot.CONTROLLER,
            "StackStatus": "CREATE_COMPLETE",
            "Tags": pilot.tags({"Project": pilot.PROJECT}),
            "EnableTerminationProtection": True,
            "Parameters": [
                {"ParameterKey": "InstanceArns", "ParameterValue": self.arn}
            ],
        }
        self.stacks = {pilot.CONTROLLER: self.controller, "ctrl-id": self.controller}
        self.enterContext(
            patch.object(pilot, "stack", side_effect=self.stacks.__getitem__)
        )
        self.cf.create_stack.side_effect = self.create
        self.cf.update_stack.side_effect = self.update
        self.enterContext(patch.object(pilot, "verify_protection"))
        self.enterContext(
            patch.object(pilot, "verify_controller", side_effect=self.verify_controller)
        )
        self.enterContext(
            patch.object(pilot, "guest_arns", side_effect=enroll.seat_arns)
        )
        self.enterContext(
            patch.object(pilot, "check_generation", side_effect=self.generation)
        )
        self.check = self.enterContext(patch.object(pilot, "verify_guest"))
        self.console = self.enterContext(patch.object(pilot, "check_console"))

    def create(self, **args):
        self.guest = {
            "StackId": "guest-id",
            "StackName": args["StackName"],
            "StackStatus": "CREATE_COMPLETE",
            "Tags": args["Tags"],
            "EnableTerminationProtection": args["EnableTerminationProtection"],
            "Outputs": [{"OutputKey": "InstanceId", "OutputValue": self.instances[1]}],
            "Parameters": args["Parameters"]
            + [{"ParameterKey": "RestoreSnapshot", "ParameterValue": ""}],
        }
        self.stacks["guest-id"] = self.stacks[self.guest["StackName"]] = self.guest
        return {"StackId": "guest-id"}

    def update(self, StackName, Parameters, **_):
        st = self.stacks[StackName]
        for p in Parameters:
            if "ParameterValue" in p:
                for k in st["Parameters"]:
                    if k["ParameterKey"] == p["ParameterKey"]:
                        k.update(p)
        st["StackStatus"] = "UPDATE_COMPLETE"

    def generation(self, seat):
        params = {
            p["ParameterKey"]: p["ParameterValue"] for p in self.guest["Parameters"]
        }
        return (
            self.guest,
            params,
            {
                "InstanceId": self.instances[1],
                "InstanceType": "m6a.2xlarge",
                "ImageId": self.cfg["image"],
            },
        )

    def verify_controller(self, seats, gen, instance):
        if (
            enroll.seat_arns(seats)
            != self.controller["Parameters"][0]["ParameterValue"]
        ):
            raise ValueError("wake policy drift")
        return self.controller, {}

    def process(self):
        worker.run(self.root, self.requests, self.ready, limits=getattr(self, "pilot_limits", worker.Limits()))

    def test_old_image_cannot_launch_without_a_data_volume(self):
        image = self.ec2.describe_images.return_value["Images"][0]
        image["BlockDeviceMappings"][0]["Ebs"]["VolumeSize"] = 128
        with self.assertRaisesRegex(ValueError, "single-disk"):
            self.process()
        self.sm.create_secret.assert_not_called()
        self.cf.create_stack.assert_not_called()

    def test_end_to_end_and_repeated_polls(self):
        before = os.umask(0o077)
        try:
            self.process()
            self.process()
        finally:
            os.umask(before)
        self.assertEqual(self.result.stat().st_mode & 0o777, 0o640)
        receipt = enroll.read_object(self.result)
        self.assertEqual(
            set(receipt), {"seat", "ssh_host_public_key", "guest_cert_pem"}
        )
        self.assertEqual(receipt["seat"]["Instance"], self.instances[1])
        self.assertEqual(
            receipt["seat"]["DeviceSHA256"],
            enroll.fingerprint(
                enroll.device_pin(self.request["device"]["client_cert_pem"])
            ),
        )
        self.assertEqual(
            self.controller["Parameters"][0]["ParameterValue"],
            enroll.seat_arns([self.old, receipt["seat"]]),
        )
        self.assertEqual(self.generation(None)[1]["Enrollment"], "closed")
        self.assertFalse((self.root / "pending").exists())
        self.assertEqual(self.cf.update_stack.call_count, 2)
        self.assertEqual(self.cf.create_stack.call_count, 1)
        self.assertNotIn("PRIVATE", self.result.read_text())

    def test_queue_budget_retry_and_out_of_order_admissions(self):
        # One fixed guest plus nineteen on demand. No real AWS endpoints.
        limits = worker.Limits(20, 7300)
        pool = [
            {"Slot": f"pilot{i:02}", "Generation": "g1", "IP": f"10.90.40.{131 + i}"}
            for i in range(2, 21)
        ]
        cfg = dict(self.cfg, pool=pool, monthly_cap_usd=7300)
        self.policy.write_text(json.dumps(cfg))
        (self.root / "config_json").write_text(
            json.dumps(dict(self.base, Enrollment={"Pool": pool}))
        )
        for invalid in (
            worker.Limits(),
            worker.Limits(19, 7300),
            worker.Limits(20, 7299),
            worker.Limits(21, 7300),
            worker.Limits(20, 7301),
        ):
            with self.assertRaises(ValueError):
                worker.run(self.root, self.requests, self.ready, limits=invalid)
        self.sts.get_caller_identity.assert_not_called()
        # $6486 shared reserve + $368 retained VPC + $446 overhead = $7300.
        self.policy.write_text(json.dumps(dict(cfg, worker_exchange_monthly_usd=447)))
        with self.assertRaisesRegex(ValueError, "budget"):
            worker.policy(self.root, limits)
        cfg["worker_exchange_monthly_usd"] = 446
        self.policy.write_text(json.dumps(cfg))
        for i, entry in enumerate(pool[1:], 3):
            mac = self.root / f"device{i}"
            mac.mkdir(mode=0o700)
            enroll.device(mac)
            seat = dict(
                entry,
                Login=f"user{i}@" + self.cfg["domain"],
                UserID=i,
                Node=f"n{i}",
                Owner=f"{i:032x}",
                Size="standard",
            )
            worker.publish(
                self.requests / (entry["Slot"] + ".json"),
                dict(
                    self.request,
                    seat=seat,
                    device=enroll.read_object(mac / "public.json"),
                ),
                shared=True,
            )
            worker.publish(
                self.requests / (entry["Slot"] + ".lease"),
                int(time.time()),
                shared=True,
            )
        # No heartbeat from 02. A bad request from 03 must not fail 04+.
        self.lease.unlink()
        bad = self.requests / "pilot03.json"
        data = bad.read_bytes()
        bad.write_text("{}")

        def run():
            worker.run(self.root, self.requests, self.ready, limits=limits)

        with self.assertRaisesRegex(ValueError, "bad reservation"):
            run()
        self.assertEqual([x.name for x in self.ready.iterdir()], ["pilot03.error"])
        bad.write_bytes(data)
        admitted = [self.old]
        for i in [4, 2, *range(5, 21), 3]:
            self.instances[1] = f"i-{i:017x}"
            run()
            if i == 4:
                worker.publish(self.lease, int(time.time()), shared=True)
            seat = enroll.read_object(self.ready / f"pilot{i:02}.json")["seat"]
            self.assertEqual(seat["Instance"], self.instances[1])
            self.assertEqual(seat["UserID"], i)
            admitted.append(seat)
            self.occupied.append(
                {
                    "InstanceId": seat["Instance"],
                    "Tags": pilot.tags(
                        {
                            "MisoWorkstation": "managed",
                            "MisoSlot": seat["Slot"],
                            "MisoOwner": seat["Owner"],
                        }
                    ),
                }
            )
            self.assertEqual(
                self.controller["Parameters"][0]["ParameterValue"],
                enroll.seat_arns(sorted(admitted, key=lambda s: s["Slot"])),
            )
        run()
        self.assertEqual(self.cf.create_stack.call_count, 19)
        self.assertEqual(len(list(self.ready.glob("*.json"))), 19)

    def test_policy_rejects_unapproved_input(self):
        for change in (
            {"account": "wrong"},
            {"domain": "other.invalid"},
            {"tailnet": "other"},
            {"monthly_cap_usd": 500},
            {"monthly_cap_usd": 751},
            {"worker_exchange_monthly_usd": 68},
            {"worker_exchange_monthly_usd": 0},
            {"worker_exchange_monthly_usd": True},
            {"pool": [self.pool, dict(self.pool, Slot="pilot03", IP="10.90.40.134")]},
        ):
            self.policy.write_text(json.dumps(dict(self.cfg, **change)))
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.process()
        self.sts.get_caller_identity.assert_not_called()

    def test_unauthorized_claims_cannot_launch(self):
        for change in (
            {"Node": "n1"},
            {"Login": "one@example.org"},
            {"UserID": 1},
            {"Owner": "override"},
            {"Size": "large"},
            {"Slot": "other"},
            {"Instance": "i-any"},
            {"IP": "10.90.40.132"},
        ):
            self.req.write_text(
                json.dumps(
                    dict(self.request, seat=dict(self.request["seat"], **change))
                )
            )
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.process()
        self.assertTrue(worker.fresh(self.ready / "pilot02.error"))
        self.sts.get_caller_identity.assert_not_called()

    def test_stale_and_future_heartbeats(self):
        for delta in (-150, 1000):
            self.lease.write_text(str(int(time.time()) + delta))
            self.process()
        self.sts.get_caller_identity.assert_not_called()

    def test_recheck_heartbeat_before_first_write(self):
        self.check.side_effect = lambda *_: self.lease.unlink()
        with self.assertRaisesRegex(ValueError, "authorization expired"):
            self.process()
        self.sm.create_secret.assert_not_called()

    def test_unknown_capacity_and_account_denied(self):
        self.sts.get_caller_identity.return_value = {"Account": "wrong"}
        with self.assertRaisesRegex(ValueError, "account"):
            self.process()
        self.sts.get_caller_identity.return_value = {"Account": pilot.ACCOUNT}
        self.occupied.append({"InstanceId": "unexpected"})
        with self.assertRaisesRegex(ValueError, "capacity"):
            self.process()
        self.sm.create_secret.assert_not_called()

    def test_interrupted_launch_recovers_exact_stack_with_expired_lease(self):
        def lost(**args):
            self.create(**args)
            raise TimeoutError

        self.cf.create_stack.side_effect = lost
        with self.assertRaises(TimeoutError):
            self.process()
        self.lease.unlink()
        self.process()
        self.assertEqual(self.cf.create_stack.call_count, 1)
        self.assertTrue(self.result.exists())

    def test_refuse_different_stack_after_interruption(self):
        with (
            patch.object(pilot, "wait", side_effect=TimeoutError),
            self.assertRaises(TimeoutError),
        ):
            self.process()
        self.guest["StackId"] = "namesake"
        # A name now resolving to a replacement must not authorize the replacement.
        self.stacks["guest-id"] = dict(self.guest, StackId="guest-id")
        with self.assertRaisesRegex(ValueError, "unexpected guest stack"):
            self.process()
        self.cf.update_stack.assert_not_called()

    def test_failed_boot_closes_grant_without_wake_or_receipt(self):
        self.console.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.process()
        self.assertEqual(self.generation(None)[1]["Enrollment"], "closed")
        self.assertFalse(self.result.exists())
        self.assertEqual(self.cf.update_stack.call_count, 1)

    def test_resume_after_wake_update(self):
        def lost(**args):
            self.update(**args)
            if args["StackName"] == "ctrl-id":
                raise TimeoutError

        self.cf.update_stack.side_effect = lost
        with self.assertRaises(TimeoutError):
            self.process()
        self.assertFalse(self.result.exists())
        self.process()
        self.assertEqual(self.cf.create_stack.call_count, 1)
        self.assertEqual(self.cf.update_stack.call_count, 2)
        self.assertTrue(self.result.exists())

    def test_policy_drift_fails_closed(self):
        self.check.side_effect = lambda seat: (
            self.controller["Parameters"][0].update(ParameterValue="unreviewed")
            if seat["Slot"] == "pilot02"
            else None
        )
        with self.assertRaisesRegex(ValueError, "drift"):
            self.process()
        self.assertFalse(self.result.exists())
        self.assertEqual(self.cf.update_stack.call_count, 1)

    def test_worker_lock_and_symlink_refusal(self):
        with (self.root / "lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            with self.assertRaises(BlockingIOError):
                self.process()
        self.req.unlink()
        self.req.symlink_to(self.policy)
        with self.assertRaises(OSError):
            self.process()
        self.sts.get_caller_identity.assert_not_called()

    def test_expired_after_secret_write_no_stack(self):
        def slow_write(**_):
            self.lease.unlink()
            return {"ARN": "test-only-arn"}

        self.sm.create_secret.side_effect = slow_write
        with self.assertRaisesRegex(ValueError, "authorization expired"):
            self.process()
        self.cf.create_stack.assert_not_called()
        self.assertTrue((self.root / "pending" / "secret").exists())

    def test_conflicting_request_cannot_redirect_completed_assignment(self):
        with (
            patch.object(pilot, "wait", side_effect=TimeoutError),
            self.assertRaises(TimeoutError),
        ):
            self.process()
        self.req.write_text(
            json.dumps(dict(self.request, seat=dict(self.request["seat"], UserID=3)))
        )
        with self.assertRaisesRegex(ValueError, "operator or enrollment changed"):
            self.process()
        self.assertEqual(self.generation(None)[1]["Enrollment"], "closed")
        self.assertFalse(self.result.exists())
        self.assertEqual(self.cf.update_stack.call_count, 1)

    def test_unsafe_permissions_and_unknown_slot_rejected(self):
        self.req.chmod(0o644)
        with self.assertRaisesRegex(ValueError, "unsafe message"):
            self.process()
        self.req.rename(self.requests / "outside.json")
        with self.assertRaisesRegex(ValueError, "unknown reservation slot"):
            self.process()
        self.sts.get_caller_identity.assert_not_called()

    def isolated_config(self):
        self.enterContext(worker.first_seat(user_id=2, login="pilot@example.org", node="n2"))
        self.base = {
            "Tailnet": "tailnet-id",
            "ControllerIP": "10.90.41.36",
            "Seats": [],
            "Enrollment": {
                "Pilot": {"Login": "pilot@example.org", "UserID": 2, "Node": "n2"},
                "Pool": [enroll.FIRST_SLOT],
            },
        }
        self.pilot_limits = worker.Limits(5, 765)
        self.cfg.update(
            monthly_cap_usd=765,
            pool=[enroll.FIRST_SLOT],
            controller_generation="misoc1",
            worker_exchange_monthly_usd=15,
        )
        self.request["seat"].update(enroll.FIRST_SLOT, Login="pilot@example.org")
        self.req.unlink()
        self.lease.unlink()
        self.req, self.lease = (
            self.requests / "miso01.json",
            self.requests / "miso01.lease",
        )
        self.result = self.ready / "miso01.json"
        for path, data in [
            (self.root / "config_json", self.base),
            (self.policy, self.cfg),
            (self.req, self.request),
            (self.lease, int(time.time())),
        ]:
            worker.publish(path, data, replace=True)
        self.occupied[0].update(
            InstanceId=worker.ORIGINAL_INSTANCE,
            InstanceType="m6a.2xlarge",
            PrivateIpAddress="10.90.40.132",
            RootDeviceName="/dev/xvda",
            BlockDeviceMappings=[
                {"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": "root"}},
                {"DeviceName": "/dev/sdf", "Ebs": {"VolumeId": "data"}},
            ],
        )
        self.occupied[0]["Tags"].extend(pilot.tags({"MisoGeneration": "g1"}))
        self.ec2.describe_volumes.return_value = {
            "Volumes": [
                {
                    "VolumeId": v,
                    "VolumeType": "gp3",
                    "Iops": 3000,
                    "Size": s,
                    "Throughput": t,
                    "Attachments": [{"InstanceId": worker.ORIGINAL_INSTANCE}],
                }
                for v, s, t in (("root", 128, 250), ("data", 172, 125))
            ]
        }
        self.controller["StackName"] = pilot.CONTROLLER
        self.controller["Parameters"][0]["ParameterValue"] = "none"
        self.stacks[pilot.CONTROLLER] = self.controller

    def test_single_isolated_guest(self):
        self.isolated_config()
        self.process()
        self.process()
        self.cf.create_stack.assert_called_once()
        args = self.cf.create_stack.call_args.kwargs
        self.assertEqual(args["StackName"], "miso-workstations-miso01-g1")
        self.assertEqual(
            self.generation(None)[1]["PerimeterStack"],
            "miso-workstations-perimeter-miso",
        )
        self.assertEqual(self.generation(None)[1]["Enrollment"], "closed")
        self.assertEqual(
            json.loads(self.sm.create_secret.call_args.kwargs["SecretString"])[
                "controller_ip"
            ],
            "10.90.41.36",
        )
        self.assertEqual(
            self.controller["Parameters"][0]["ParameterValue"],
            f"arn:aws:ec2:us-east-2:{pilot.ACCOUNT}:instance/{self.instances[1]}",
        )
        self.assertEqual(enroll.read_object(self.result)["seat"]["UserID"], 2)
        self.ec2.describe_volumes.assert_called_once()

    def test_first_seat_requires_operator_binding(self):
        self.isolated_config()
        for change in (
            {"Login": "another@example.org"},
            {"Node": "new-device"},
            {"UserID": 3},
            {"IP": "10.90.41.132"},
            {"Slot": "pilot01"},
            {"Generation": "g2"},
        ):
            with self.subTest(change=change):
                worker.publish(
                    self.req,
                    dict(self.request, seat=dict(self.request["seat"], **change)),
                    replace=True,
                )
                with self.assertRaises(ValueError):
                    self.process()
        for change in (
            {"worker_exchange_monthly_usd": 14},
            {"monthly_cap_usd": 761},
            {"worker_exchange_monthly_usd": 20},
            {"controller_generation": "c1"},
            {"pool": []},
            {"domain": "elsewhere.org"},
        ):
            worker.publish(self.policy, dict(self.cfg, **change), replace=True)
            with self.assertRaises(ValueError):
                worker.policy(self.root, self.pilot_limits)
        for change in (
            {"Pilot": {"Login": "pilot@example.org", "UserID": 2, "Node": "changed"}},
            {"Pool": []},
        ):
            with self.assertRaises(ValueError):
                enroll.validate_config(
                    dict(self.base, Enrollment=dict(self.base["Enrollment"], **change))
                )
        self.sts.get_caller_identity.assert_not_called()

    def test_first_seat_rejects_foreign_inventory_or_unbudgeted_ebs(self):
        self.isolated_config()
        for change in (
            {"InstanceId": self.old["Instance"]},
            {"InstanceType": "r7i.2xlarge"},
            {"PrivateIpAddress": "10.90.40.133"},
        ):
            with patch.dict(self.occupied[0], change), self.assertRaises(ValueError):
                self.process()
        volumes = self.ec2.describe_volumes.return_value["Volumes"]
        for v in volumes:
            for change in (
                {"Size": 300},
                {"Throughput": 500},
                {"Iops": 6000},
                {"VolumeType": "io2"},
            ):
                with (
                    patch.dict(v, change),
                    self.assertRaisesRegex(ValueError, "disk charges"),
                ):
                    self.process()
        self.sm.create_secret.assert_not_called()
        self.cf.create_stack.assert_not_called()

    def test_first_seat_context_resets_on_error(self):
        with (
            self.assertRaises(ValueError),
            worker.first_seat(user_id=2, login="other@example.org", node="n2"),
        ):
            self.fail()
        with (
            self.assertRaises(RuntimeError),
            worker.first_seat(user_id=2, login="pilot@example.org", node="n2"),
        ):
            with (
                self.assertRaises(ValueError),
                worker.first_seat(user_id=2, login="pilot@example.org", node="n2"),
            ):
                self.fail()
            raise RuntimeError()
        self.assertEqual(pilot.CONTROLLER, "miso-workstations-controller")
        self.assertEqual(pilot.PERIMETER, "miso-workstations-perimeter")
        self.assertEqual(pilot.PREFIX, "10.90.40")
        self.assertIsNone(enroll.FIRST_SEAT)
        with self.assertRaises(ValueError):
            enroll.validate_config(dict(self.base, Seats=[]))

    def setup_team(self):
        self.enterContext(worker.team())
        self.has_marker = self.enterContext(
            patch.object(pilot, "console_has", return_value=True)
        )
        # The role binding itself is exercised in test_team_templates. Keep
        # the real submit path and checkpoint active in either operator mode.
        self.iam = Mock()
        self.bind = self.enterContext(patch.object(team_templates, "bind_profile"))
        self.req.unlink()
        self.lease.unlink()
        self.limits = worker.Limits(20, 7300)
        self.base.update(
            ControllerIP="10.90.41.37",
            Seats=[],
            Enrollment={"Pool": enroll.TEAM_POOL},
        )
        self.cfg.update(
            controller_generation="teamc1",
            pool=enroll.TEAM_POOL,
            monthly_cap_usd=7300,
            worker_exchange_monthly_usd=65,
        )
        worker.publish(self.policy, self.cfg, replace=True)
        worker.publish(self.root / "config_json", self.base, replace=True)
        self.urls = {
            item["Slot"]: {
                action: f"https://sample-bucket.s3.us-east-2.amazonaws.com/team/templates/{2 * i + n:064x}.json"
                for n, action in enumerate(["create", "close"])
            }
            for i, item in enumerate(enroll.TEAM_POOL)
        }
        enroll.save(self.root / "templates.json", self.urls)
        name = pilot.PROJECT + "-team-network"
        self.stacks[name] = {
            "StackName": name,
            "StackStatus": "CREATE_COMPLETE",
            "Outputs": [{"OutputKey": "BucketName", "OutputValue": "sample-bucket"}],
        }
        self.controller["StackName"] = pilot.CONTROLLER
        self.controller["Parameters"][0]["ParameterValue"] = "none"
        pilot.verify_controller.side_effect = None
        pilot.verify_controller.return_value = self.controller, {}
        self.disks = self.enterContext(patch.object(pilot, "verify_disk_budget"))
        self.occupied[:] = [
            {
                "InstanceId": instance,
                "PrivateIpAddress": ip,
                "InstanceType": "m6a.2xlarge",
                "Tags": pilot.tags(
                    {
                        "MisoSlot": name,
                        "MisoGeneration": "g1",
                        "MisoWorkstation": "managed",
                        "MisoOwner": name,
                    }
                ),
            }
            for instance, name, ip in [
                (worker.ORIGINAL_INSTANCE, "pilot01", "10.90.40.132"),
                (worker.ISOLATED_INSTANCE, "miso01", "10.90.41.133"),
            ]
        ]
        self.writer, self.secrets = Mock(), Mock()
        self.secrets.create_secret.return_value = {"ARN": "test-only-arn"}

        def create(**args):
            result = self.create(**args)
            self.guest["RoleARN"] = args["RoleARN"]
            return result

        self.writer.create_stack.side_effect = create
        self.writer.update_stack.side_effect = self.update
        self.sts.assume_role.return_value = {"Credentials": {"test": True}}

        def connect(service, credentials=None):
            if credentials == {"test": True}:
                return {
                    "cloudformation": self.writer,
                    "secretsmanager": self.secrets,
                    "iam": self.iam,
                }[service]
            self.assertIsNone(credentials)
            return {"cloudformation": self.cf, "sts": self.sts, "ec2": self.ec2}[
                service
            ]

        pilot.connect.side_effect = connect

    def team_request(self, i):
        device = self.root / f"device{i}"
        device.mkdir()
        enroll.device(device)
        slot = f"miso{i:02}"
        seat = {
            "Slot": slot,
            "Generation": "g1",
            "IP": f"10.90.41.{132 + i}",
            "Login": f"user{i}@example.org",
            "UserID": i,
            "Node": f"n{i}",
            "Owner": f"{i:032x}",
            "Size": "standard",
        }
        self.instances[1] = f"i-{i:017x}"
        req = dict(
            self.request, seat=seat, device=enroll.read_object(device / "public.json")
        )
        worker.publish(self.requests / (slot + ".json"), req, shared=True)
        worker.publish(self.requests / (slot + ".lease"), int(time.time()), shared=True)
        return req

    def run_team(self):
        worker.run(self.root, self.requests, self.ready, limits=self.limits)

    def test_fresh_team_needs_no_separate_pilots(self):
        self.setup_team()
        with patch.object(worker, "ORIGINAL_INSTANCE", None), patch.object(
            worker, "ISOLATED_INSTANCE", None
        ):
            self.assertEqual(worker.retained_instances(), {})
            self.occupied.clear()
            self.team_request(2)
            for _ in range(3):  # submit, close, admit
                self.run_team()
            self.assertTrue((self.ready / "miso02.json").exists())
            self.writer.create_stack.assert_called_once()
            self.disks.assert_not_called()

    def test_retained_inventory_rejects_bad_ids(self):
        self.setup_team()
        for value in ("", "i-123", worker.ORIGINAL_INSTANCE):
            with patch.object(worker, "ISOLATED_INSTANCE", value), self.assertRaises(ValueError):
                worker.policy(self.root, self.limits)

    def test_team_all_slots_only_write_through_scoped_roles(self):
        self.setup_team()
        for i in range(2, 22):
            slot = f"miso{i:02}"
            self.team_request(i)
            for _ in range(3):
                self.run_team()
            seat = enroll.read_object(self.ready / (slot + ".json"))["seat"]
            self.assertEqual(seat["Instance"], self.instances[1])
            self.occupied.append(
                {
                    "InstanceId": seat["Instance"],
                    "Tags": pilot.tags(
                        {
                            "MisoSlot": slot,
                            "MisoWorkstation": "managed",
                            "MisoOwner": seat["Owner"],
                        }
                    ),
                }
            )
            role = f"arn:aws:iam::{pilot.ACCOUNT}:role/miso-team-{slot}"
            for call in self.sts.assume_role.call_args_list[-2:]:
                self.assertEqual(
                    call.kwargs,
                    {"RoleArn": role + "-submit", "RoleSessionName": "miso-team"},
                )
            for method, action in [
                (self.writer.create_stack, "create"),
                (self.writer.update_stack, "close"),
            ]:
                args = method.call_args.kwargs
                self.assertEqual(args["TemplateURL"], self.urls[slot][action])
                self.assertEqual(args["RoleARN"], role + "-exec")
                self.assertNotIn("TemplateBody", args)
                self.assertNotIn("UsePreviousTemplate", args)
            secret = self.secrets.create_secret.call_args.kwargs
            self.assertEqual(
                json.loads(secret["SecretString"])["controller_ip"], "10.90.41.37"
            )
            self.assertEqual(self.generation(None)[1]["Enrollment"], "closed")
        self.run_team()
        self.assertEqual(self.sts.assume_role.call_count, 40)
        self.assertEqual(self.writer.create_stack.call_count, 20)
        self.assertEqual(self.writer.update_stack.call_count, 20)
        self.assertEqual(self.secrets.create_secret.call_count, 20)
        self.disks.assert_any_call(self.occupied[0], 250)
        self.disks.assert_any_call(self.occupied[1], 125)
        self.cf.create_stack.assert_not_called()
        self.cf.update_stack.assert_not_called()
        self.sm.create_secret.assert_not_called()

    def test_team_rejects_drift_before_submit(self):
        self.setup_team()
        req = self.team_request(2)
        with self.assertRaises(ValueError):
            self.process()
        for change in (
            {"Login": "test@evil.example.org"},
            {"IP": "10.90.41.133"},
            {"Slot": "miso01"},
        ):
            with self.assertRaises(ValueError):
                enroll.validate_owner(dict(req["seat"], **change))
        for change in (
            {"pool": []},
            {"controller_generation": "misoc1"},
            {"worker_exchange_monthly_usd": 64},
            {"worker_exchange_monthly_usd": 462},
        ):
            worker.publish(self.policy, dict(self.cfg, **change), replace=True)
            with self.assertRaises(ValueError):
                worker.policy(self.root, self.limits)
        worker.publish(self.policy, self.cfg, replace=True)
        for url in (
            self.urls["miso03"]["create"],
            self.urls["miso02"]["close"].replace("sample-bucket", "other-bucket"),
            self.urls["miso02"]["close"] + "?altered",
        ):
            with patch.dict(self.urls["miso02"], close=url):
                worker.publish(self.root / "templates.json", self.urls, replace=True)
                with self.assertRaises(ValueError):
                    self.run_team()
        worker.publish(self.root / "templates.json", self.urls, replace=True)
        for change in (
            {"InstanceId": self.old["Instance"]},
            {"PrivateIpAddress": "10.90.41.134"},
            {"Tags": self.occupied[0]["Tags"]},
            {"InstanceType": "m6a.4xlarge"},
        ):
            with patch.dict(self.occupied[1], change), self.assertRaises(ValueError):
                self.run_team()
        self.sts.assume_role.assert_not_called()

    def setup_parallel(self):
        self.setup_team()
        self.enterContext(
            patch.object(pilot, "wait", side_effect=AssertionError("blocking poll"))
        )
        self.hosts = {}

        def create(**args):
            self.create(**args)
            params = {p["ParameterKey"]: p["ParameterValue"] for p in args["Parameters"]}
            slot = params["Slot"]
            host = {
                "ImageId": params["ImageId"],
                "PrivateIpAddress": pilot.PREFIX + "." + params["HostOctet"],
                "InstanceType": "m6a.2xlarge",
                "InstanceId": f"i-{int(slot[4:]):017x}",
                "Tags": pilot.tags({
                    "Project": pilot.PROJECT,
                    "MisoOwner": params["Owner"],
                    "MisoSlot": slot,
                    "MisoGeneration": "g1",
                    "MisoWorkstation": "managed",
                    "aws:cloudformation:stack-id": slot,
                }),
            }
            self.hosts[slot] = host
            self.guest.update(
                StackId=slot, StackStatus="CREATE_IN_PROGRESS", RoleARN=args["RoleARN"]
            )
            self.stacks[slot] = self.guest
            return {"StackId": slot}

        def generation(seat):
            slot = seat["Slot"]
            stack = self.stacks[slot]
            params = {p["ParameterKey"]: p["ParameterValue"] for p in stack["Parameters"]}
            return stack, params, self.hosts[slot]

        self.writer.create_stack.side_effect = create
        pilot.check_generation.side_effect = generation

    def test_team_parallel_cap_and_out_of_order_admission(self):
        self.setup_parallel()
        for i in range(2, 6):
            self.team_request(i)
        self.run_team()
        self.assertEqual(set(self.hosts), {"miso02", "miso03", "miso04"})
        self.assertEqual(len(list(self.root.glob("pending-*"))), 3)
        self.run_team()
        self.assertEqual(self.writer.create_stack.call_count, 3)
        self.assertEqual(list(self.ready.iterdir()), [])
        # Slow first slot, third guest visible but still creating. An
        # interrupted client must not prevent closure of the second slot.
        self.occupied.extend([self.hosts["miso03"], self.hosts["miso04"]])
        self.stacks["miso03"]["StackStatus"] = "CREATE_COMPLETE"
        (self.requests / "miso03.lease").unlink()
        self.run_team()
        self.writer.update_stack.assert_called_once()
        self.assertEqual(list(self.ready.iterdir()), [])
        self.stacks["miso03"]["StackStatus"] = "UPDATE_IN_PROGRESS"
        self.run_team()
        self.assertEqual(list(self.ready.iterdir()), [])
        self.stacks["miso03"]["StackStatus"] = "UPDATE_COMPLETE"
        self.has_marker.return_value = False
        self.run_team()
        self.assertEqual(list(self.ready.iterdir()), [])
        self.has_marker.return_value = True
        self.run_team()
        self.assertEqual(self.writer.create_stack.call_count, 4)
        self.assertTrue((self.root / "pending-miso05").is_dir())
        self.assertEqual([p.name for p in self.ready.iterdir()], ["miso03.json"])
        for slot in ("miso02", "miso04", "miso05"):
            self.stacks[slot]["StackStatus"] = "CREATE_COMPLETE"
        self.run_team()
        self.run_team()
        self.run_team()
        self.assertEqual(self.writer.update_stack.call_count, 4)
        self.assertEqual(self.writer.create_stack.call_count, 4)
        self.assertEqual(list(self.root.glob("pending-*")), [])
        self.assertEqual(len(list(self.ready.glob("*.json"))), 4)
        for slot, host in self.hosts.items():
            seat = enroll.read_object(self.ready / (slot + ".json"))["seat"]
            self.assertEqual(seat["Instance"], host["InstanceId"])
            self.assertEqual(seat["Slot"], slot)

    def test_pending_identity_and_inventory_reserved_before_admission(self):
        self.setup_parallel()
        first = self.team_request(2)
        self.run_team()
        second = self.team_request(3)
        path = self.requests / "miso03.json"
        for key in ("UserID", "Node", "Login", "Owner"):
            changed = dict(second["seat"], **{key: first["seat"][key]})
            worker.publish(path, dict(second, seat=changed), replace=True)
            with self.assertRaisesRegex(ValueError, "already assigned"):
                self.run_team()
        worker.publish(path, dict(second, device=first["device"]), replace=True)
        with self.assertRaisesRegex(ValueError, "already assigned"):
            self.run_team()
        worker.publish(path, second, replace=True)
        host = self.hosts["miso02"]
        self.occupied.append(host)
        for change in (
            {"ImageId": "wrong"},
            {"PrivateIpAddress": "10.90.41.141"},
            {"PublicIpAddress": "192.0.2.1"},
            {"InstanceType": "m6a.8xlarge"},
            {"Tags": pilot.tags({"aws:cloudformation:stack-id": "miso02"})},
            {"Tags": pilot.tags({"aws:cloudformation:stack-id": "different"})},
        ):
            with patch.dict(host, change), self.assertRaises(ValueError):
                self.run_team()
        self.occupied.append(host.copy())
        with self.assertRaisesRegex(ValueError, "capacity"):
            self.run_team()
        self.writer.create_stack.assert_called_once()

    def test_pending_timeout_closes_even_when_another_recovery_fails(self):
        self.setup_parallel()
        for i in (2, 3):
            self.team_request(i)
        self.run_team()
        self.has_marker.return_value = False
        for slot in ("miso02", "miso03"):
            self.stacks[slot]["StackStatus"] = "CREATE_COMPLETE"
            (self.requests / (slot + ".lease")).unlink()
        self.run_team()
        self.writer.update_stack.assert_not_called()
        # Restart before either boot finishes. Do not reset the deadline or
        # send another CreateStack even if the stack receipt was interrupted.
        (self.root / "pending-miso03" / "stack").unlink()
        with patch.object(worker.time, "time", return_value=time.time() + 650):
            with self.assertRaises(TimeoutError):
                self.run_team()
        self.assertEqual(self.writer.update_stack.call_count, 2)
        self.assertEqual(self.writer.create_stack.call_count, 2)
        self.assertEqual(len(list(self.ready.glob("*.error"))), 2)
        self.assertEqual(list(self.ready.glob("*.json")), [])
        self.assertEqual(
            worker.read_message(self.root / "pending-miso03" / "stack"), "miso03"
        )

    def test_parallel_create_response_lost_rebinds_without_relaunch(self):
        self.setup_parallel()
        self.team_request(2)
        self.team_request(3)
        create = self.writer.create_stack.side_effect

        def lost_response(**args):
            create(**args)
            raise TimeoutError("response lost after AWS accepted CreateStack")

        self.writer.create_stack.side_effect = lost_response
        with self.assertRaisesRegex(TimeoutError, "response lost"):
            self.run_team()
        work = self.root / "pending-miso02"
        self.assertFalse((work / "stack").exists())
        self.writer.create_stack.side_effect = create
        (self.requests / "miso02.lease").unlink()
        self.run_team()
        self.writer.create_stack.assert_called_once()
        self.assertFalse((self.ready / "miso03.error").exists())
        stack = self.stacks["miso02"]
        stack["StackStatus"] = "CREATE_COMPLETE"
        secret = next(p for p in stack["Parameters"]
                      if p["ParameterKey"] == "EnrollmentSecretArn")
        with patch.dict(secret, ParameterValue="different"):
            with self.assertRaisesRegex(ValueError, "unexpected guest stack"):
                self.run_team()
        self.writer.update_stack.assert_not_called()
        self.assertFalse((work / "stack").exists())
        self.occupied.append(self.hosts["miso02"])
        self.run_team()
        self.assertEqual(worker.read_message(work / "stack"), "miso02")
        self.assertEqual(self.writer.create_stack.call_count, 2)
        self.assertEqual(set(self.hosts), {"miso02", "miso03"})
        self.run_team()
        self.assertTrue((self.ready / "miso02.json").exists())
        self.assertFalse((self.ready / "miso03.json").exists())
        self.writer.update_stack.assert_called_once()

    @patch.object(team_templates, "PRECREATE_PROFILES", True)
    def test_profile_binding_rechecks_lease_before_stack_creation(self):
        self.setup_team()
        request = self.team_request(2)
        self.bind.side_effect = lambda *_: (self.requests / "miso02.lease").unlink()
        with self.assertRaisesRegex(ValueError, "authorization expired"):
            self.run_team()
        self.bind.assert_called_once_with(
            self.iam, "miso02", request["seat"]["Owner"], "test-only-arn"
        )
        self.assertTrue((self.root / "pending-miso02" / "bound").exists())
        self.writer.create_stack.assert_not_called()

    def test_stalled_stack_stops_new_launches_but_not_sibling_closure(self):
        self.setup_parallel()
        self.team_request(2)
        self.team_request(3)
        self.run_team()
        self.run_team()  # both CREATE clocks have started
        self.team_request(4)
        self.stacks["miso03"]["StackStatus"] = "CREATE_COMPLETE"
        with patch.object(worker.time, "time", return_value=time.time() + 605):
            worker.publish(self.requests / "miso04.lease", int(time.time()), replace=True)
            with self.assertRaisesRegex(TimeoutError, "CREATE"):
                self.run_team()
            self.assertEqual(self.writer.create_stack.call_count, 2)
            self.writer.update_stack.assert_called_once()
            self.assertTrue((self.root / "pending-miso02").is_dir())
            self.assertTrue((self.ready / "miso02.error").exists())
            with self.assertRaisesRegex(TimeoutError, "CREATE"):
                self.run_team()
            self.assertTrue((self.ready / "miso03.json").exists())
            self.assertEqual(self.writer.create_stack.call_count, 2)
