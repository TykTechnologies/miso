"""Offline exercise of S3 transfer, the real worker lock and launch checks."""

import io
import json
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from unittest.mock import patch

import enroll
import pilot
import selfservice
import team_worker as team


class S3Error(Exception):
    def __init__(self, code):
        super().__init__("DO NOT PRINT")
        self.response = {"Error": {"Code": code, "Message": "DO NOT PRINT"}}


class LocalS3:
    def __init__(self):
        self.objects = {}
        self.fail_once = False

    def get_paginator(self, operation):
        assert operation == "list_objects_v2"
        return self

    def paginate(self, *, Bucket, Prefix, ExpectedBucketOwner):
        assert Bucket == "bucket" and ExpectedBucketOwner == pilot.ACCOUNT
        assert Prefix == "team/shared/v1/requests/"
        for key in list(self.objects):
            if key.startswith(Prefix):
                yield {"Contents": [{"Key": key}]}

    def get_object(self, *, Bucket, Key, ExpectedBucketOwner, Range):
        assert Bucket == "bucket" and ExpectedBucketOwner == pilot.ACCOUNT
        assert Range == "bytes=0-16384"
        return {"Body": io.BytesIO(self.objects[Key])}

    def put_object(self, *, Bucket, Key, ExpectedBucketOwner, Body, IfNoneMatch=None):
        assert Bucket == "bucket" and ExpectedBucketOwner == pilot.ACCOUNT
        assert Key.startswith("team/shared/v1/ready/")
        if Key.endswith(".json"):
            assert IfNoneMatch == "*"
            if Key in self.objects:
                raise S3Error("PreconditionFailed")
        self.objects[Key] = Body
        if self.fail_once:
            self.fail_once = False
            raise S3Error("RequestTimeout")


class TeamWorkerTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state, self.requests, self.ready = (
            self.root / name for name in ("state", "requests", "ready")
        )
        for path in self.state, self.requests, self.ready:
            path.mkdir(mode=0o700)
        self.cfg = {
            "account": pilot.ACCOUNT,
            "tailnet": "T",
            "domain": "example.org",
            "image": "ami-" + "1" * 17,
            "monthly_cap_usd": 7300,
            "worker_exchange_monthly_usd": 65,
            "controller_generation": "teamc1",
            "controller_instance": "i-" + "2" * 17,
            "pool": enroll.TEAM_POOL,
        }
        enroll.save(self.state / "provisioner.json", self.cfg)
        enroll.save(
            self.state / "config_json",
            {
                "Tailnet": "T",
                "ControllerIP": "10.90.41.37",
                "Seats": [],
                "Enrollment": {"Pool": enroll.TEAM_POOL},
            },
        )
        with selfservice.team():
            enroll.prepare_controller(self.state)
        enroll.device(self.root)
        self.req = {
            "seat": dict(
                enroll.TEAM_POOL[0],
                Login="user@example.org",
                Owner="a" * 32,
                UserID=2,
                Node="node",
                Size="standard",
            ),
            "device": enroll.read_object(self.root / "public.json"),
            "tailnet": "T",
        }
        self.result = {
            "seat": dict(
                self.req["seat"],
                Instance="i-" + "a" * 17,
                DeviceSHA256=enroll.fingerprint(
                    enroll.device_pin(self.req["device"]["client_cert_pem"])
                ),
            ),
            "guest_cert_pem": "public",
            "ssh_host_public_key": "host",
        }
        self.s3 = LocalS3()
        self.req_key = team.REQUESTS + "miso02.json"
        self.lease_key = team.REQUESTS + "miso02.lease"
        self.ready_key = team.READY + "miso02.json"
        self.now = int(time.time())
        self.s3.objects[self.req_key] = json.dumps(self.req).encode()
        self.stamp(self.now - 10)
        self.local_lease = self.requests / "miso02.lease"
        connect = patch.object(
            pilot, "connect", side_effect={"s3": self.s3}.__getitem__
        )
        connect.start()
        self.addCleanup(connect.stop)
        self.exchange = team.Exchange(self.root, "bucket")

    def stamp(self, ts):
        self.s3.objects[self.lease_key] = json.dumps(ts).encode()

    def test_scope_and_freshness(self):
        self.s3.objects[team.REQUESTS + "../state/overwrite.json"] = b"bad"
        with selfservice.team(), patch.object(selfservice, "launch") as launch:
            for value in (self.now - 91, self.now + 300, True, "new"):
                self.stamp(value)
                self.exchange.receive_all()
                self.exchange.provision()
                self.assertEqual(list(self.requests.iterdir()), [])
                launch.assert_not_called()
            self.stamp(self.now - 10)
            self.exchange.receive_all()
            self.assertEqual(selfservice.read_message(self.local_lease), self.now - 10)
            self.exchange.provision()
            launch.assert_called_once()
            self.stamp(self.now - 50)
            self.exchange.receive_all()
            self.assertEqual(selfservice.read_message(self.local_lease), self.now - 10)
            self.stamp(self.now)
            for body in (
                b"x" * 16385,
                b'{"a":1,"a":2}',
                json.dumps(
                    dict(self.req, seat=dict(self.req["seat"], Node="changed"))
                ).encode(),
            ):
                self.s3.objects[self.req_key] = body
                with self.assertRaises(ValueError):
                    self.exchange.receive("miso02", self.cfg)
                self.assertEqual(
                    selfservice.read_message(self.local_lease), self.now - 10
                )
            with self.assertRaises(ValueError):
                self.exchange.receive("../state/overwrite", self.cfg)
            with self.assertRaises(ValueError):
                self.exchange.send("../state/overwrite")

    def test_stale_during_launch(self):
        def deploy(*args, checkpoint, **kwargs):
            selfservice.publish(self.local_lease, self.now - 120, replace=True)
            checkpoint("launch", "unused")

        with (
            selfservice.team(),
            patch.object(selfservice, "aws"),
            patch.object(selfservice, "verified_controller"),
            patch.object(pilot, "team_templates"),
            patch.object(pilot, "deploy_guest", side_effect=deploy) as deploy_call,
            redirect_stderr(io.StringIO()),
        ):
            self.exchange.receive_all()
            self.exchange.provision()
            deploy_call.assert_called_once()
            self.assertFalse((self.state / "pending").exists())
            self.exchange.publish_all()
            self.assertTrue(
                team.fresh(json.loads(self.s3.objects[team.READY + "miso02.error"]))
            )
            self.assertNotIn(self.ready_key, self.s3.objects)

    def test_lease_advances_while_provisioning(self):
        stop = threading.Event()
        observed = []

        def launch(*args):
            self.stamp(self.now)
            end = time.monotonic() + 3
            while time.monotonic() < end:
                if selfservice.read_message(self.local_lease) == self.now:
                    observed.append("updated")
                    break
                time.sleep(0.01)
            stop.set()

        with (
            patch.object(selfservice, "launch", side_effect=launch),
            patch.object(team, "INTERVAL", 0.02),
        ):
            guard = threading.Timer(5, stop.set)
            guard.start()
            try:
                team.run(self.root, "bucket", stop)
            finally:
                guard.cancel()
        self.assertEqual(observed, ["updated"])
        self.assertFalse(enroll.TEAM)

    def test_recover_timeout_without_new_lease(self):
        pending = self.state / "pending"
        pending.mkdir(mode=0o700)
        enroll.save(pending / "seat.json", self.req["seat"])

        def reconcile(*args):
            if not (self.ready / "miso02.error").exists():
                raise S3Error("RequestTimeout")
            selfservice.publish(self.ready / "miso02.json", self.result)

        with (
            selfservice.team(),
            patch.object(selfservice, "aws"),
            patch.object(selfservice, "reconcile", side_effect=reconcile) as retry,
            patch.object(selfservice, "launch") as launch,
            redirect_stderr(io.StringIO()) as log,
        ):
            self.exchange.provision()
            self.exchange.publish_all()
            self.assertIn(team.READY + "miso02.error", self.s3.objects)
            self.exchange.provision()
            self.s3.fail_once = True
            self.exchange.publish_all()
            self.assertEqual(retry.call_count, 2)
            launch.assert_not_called()
            self.assertNotIn("DO NOT PRINT", log.getvalue())
            self.assertIn("RequestTimeout", log.getvalue())
            self.assertIn("selfservice.py:", log.getvalue())
            restarted = team.Exchange(self.root, "bucket")
            restarted.send("miso02")
            self.assertEqual(json.loads(self.s3.objects[self.ready_key]), self.result)
            self.s3.objects[self.ready_key] = b'{"unexpected":1}'
            with self.assertRaises(ValueError):
                team.Exchange(self.root, "bucket").send("miso02")
            self.assertEqual(self.s3.objects[self.ready_key], b'{"unexpected":1}')

    def test_private_directories(self):
        self.requests.chmod(0o750)
        with self.assertRaises(ValueError):
            team.Exchange(self.root, "bucket")
