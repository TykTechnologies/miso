"""Offline tests of the team controller exchange with a simulated AWS CLI."""

import hashlib
import json
import os
import ssl
import subprocess
import tempfile
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from unittest.mock import patch


class TeamExchange(unittest.TestCase):
    def setUp(self):
        path = (
            Path(__file__).resolve().parents[1]
            / "packaging/controller/team-exchange.py"
        )
        spec = spec_from_file_location("team_bridge", path)
        self.bridge = module_from_spec(spec)
        spec.loader.exec_module(self.bridge)
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bridge.ROOT = self.root
        for name in ("requests", "ready"):
            (self.root / name).mkdir(mode=0o700)
        self.request = self.root / "requests/miso02.json"
        self.lease = self.request.with_suffix(".lease")
        self.ready = self.root / "ready/miso02.json"
        self.req = {
            "tailnet": "test",
            "seat": {
                "Slot": "miso02",
                "Size": "standard",
                "IP": "10.90.41.134",
                "Generation": "g1",
                "Owner": "f" * 32,
                "Login": "user@example.org",
                "UserID": 5,
                "Node": "node",
            },
            "device": {
                "client_cert_pem": ssl.DER_cert_to_PEM_cert(b"test"),
                "ssh_public_key": "device",
            },
        }
        self.receipt = {
            "seat": dict(
                self.req["seat"],
                Instance="i-" + "1" * 17,
                DeviceSHA256=hashlib.sha256(b"test").hexdigest(),
            ),
            "guest_cert_pem": "pin",
            "ssh_host_public_key": "host",
        }
        self.write(self.request, self.req)
        self.now = 1900000000
        self.enterContext(patch.object(self.bridge.time, "time", return_value=self.now))
        self.cli = self.enterContext(
            patch.object(self.bridge.subprocess, "run", side_effect=self.aws)
        )
        self.bucket = "team-test"
        self.objects = {}
        self.sent = {}
        self.req_key = "team/shared/v1/requests/miso02.json"
        self.lease_key = "team/shared/v1/requests/miso02.lease"
        self.ready_key = "team/shared/v1/ready/miso02.json"

    def aws(self, cmd, env, capture_output, timeout, check):
        self.assertFalse(check)

        def arg(flag):
            return cmd[cmd.index(flag) + 1]

        self.assertTrue(capture_output and timeout <= 10)
        self.assertEqual(cmd[:2], ["/usr/bin/aws", "s3api"])
        self.assertEqual(arg("--bucket"), self.bucket)
        self.assertEqual(arg("--region"), "us-east-2")
        self.assertEqual(arg("--expected-bucket-owner"), "123456789012")
        self.assertNotIn("AWS_ACCESS_KEY_ID", env)
        self.assertEqual(env["AWS_EC2_METADATA_V1_DISABLED"], "true")
        self.assertEqual(env["AWS_SHARED_CREDENTIALS_FILE"], "/dev/null")
        key = arg("--key")
        self.assertIn(key, (self.req_key, self.lease_key, self.ready_key))
        if cmd[2] == "put-object":
            self.assertNotEqual(key, self.ready_key)
            if key == self.req_key:
                self.assertEqual(arg("--if-none-match"), "*")
                if key in self.objects:
                    return subprocess.CompletedProcess(
                        cmd, 1, stderr=b"(PreconditionFailed)"
                    )
            self.objects[key] = Path(arg("--body")).read_bytes()
        else:
            self.assertEqual(cmd[2], "get-object")
            self.assertEqual(arg("--range"), "bytes=0-16384")
            if key not in self.objects:
                return subprocess.CompletedProcess(cmd, 1, stderr=b"(AccessDenied)")
            Path(cmd[-1]).write_bytes(self.objects[key][:16385])
        return subprocess.CompletedProcess(cmd, 0)

    def poll(self):
        self.bridge.poll(self.bucket, "miso02", self.sent)

    def write(self, path, data):
        path.write_bytes(json.dumps(data).encode())
        path.chmod(0o640)

    def test_immutable_and_retry(self):
        self.poll()
        self.assertEqual(self.objects, {self.req_key: self.request.read_bytes()})
        self.sent.clear()
        self.poll()
        self.write(self.request, dict(self.req, tailnet="other"))
        for _ in range(2):
            with self.assertRaises(ValueError):
                self.poll()
            self.sent.clear()
        self.assertEqual(json.loads(self.objects[self.req_key]), self.req)

    def test_lease_and_late_receipt(self):
        for invalid in (self.now - 91, self.now + 1):
            self.write(self.lease, invalid)
            os.utime(self.lease, (self.now, self.now))
            self.poll()
            self.assertNotIn(self.lease_key, self.objects)
        for valid in (self.now - 90, self.now - 5):
            self.write(self.lease, valid)
            self.poll()
            self.assertEqual(self.objects[self.lease_key], self.lease.read_bytes())
        self.write(self.lease, self.now - 9)
        self.poll()
        self.assertEqual(json.loads(self.objects[self.lease_key]), self.now - 5)
        self.lease.unlink()
        self.objects[self.ready_key] = json.dumps(self.receipt).encode()
        self.poll()
        self.assertEqual(json.loads(self.ready.read_bytes()), self.receipt)
        self.assertEqual(self.ready.stat().st_mode & 0o777, 0o640)
        with self.assertRaises(FileExistsError):
            self.bridge.install(self.ready, b"other")
        self.cli.reset_mock()
        self.poll()
        self.cli.assert_not_called()

    def test_invalid_receipt(self):
        for raw in (
            b"x" * 16385,
            b'{"seat":1,"seat":2}',
            json.dumps(
                dict(self.receipt, seat=dict(self.receipt["seat"], UserID=6))
            ).encode(),
        ):
            self.objects[self.ready_key] = raw
            with self.assertRaises(ValueError):
                self.poll()
            self.assertFalse(self.ready.exists())

    def test_paths(self):
        self.assertEqual(len(self.bridge.SLOTS), 20)
        self.assertEqual(self.bridge.SLOTS["miso21"], "10.90.41.153")
        for slot in ("miso01", "miso22", "../miso02", "miso02/../miso02"):
            with self.assertRaises(ValueError):
                self.bridge.poll(self.bucket, slot, {})
        for name in (
            "requests/../ready/miso02.json",
            "requests/miso02.json/../x",
            "ready/miso02.json",
        ):
            with self.assertRaises(ValueError):
                self.bridge.transfer(self.bucket, name, b"body")
        self.ready.symlink_to(self.request)
        with self.assertRaises(OSError):
            self.poll()
        self.ready.unlink()
        self.request.chmod(0o644)
        with self.assertRaises(ValueError):
            self.poll()
        self.cli.assert_not_called()
