"""Exercise both ends of the one-seat bridge without real credentials or AWS."""

import io
import json
import tempfile
import time
import unittest
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from unittest.mock import MagicMock, patch
from urllib.error import HTTPError

import enroll
import pilot_exchange as exchange
import selfservice


class FakeS3:
    class exceptions:
        class NoSuchKey(Exception):
            pass

        class ClientError(Exception):
            def __init__(self):
                self.response = {"Error": {"Code": "PreconditionFailed"}}

    def __init__(self):
        self.objects = {}

    def generate_presigned_url(self, op, Params, ExpiresIn):
        return f"https://{Params['Bucket']}.s3.us-east-2.amazonaws.com/{Params['Key']}?op={op}"

    def put_object(self, *, Bucket, Key, ExpectedBucketOwner, Body, IfNoneMatch):
        if Key in self.objects:
            raise self.exceptions.ClientError()
        self.objects[Key] = Body

    def get_object(self, *, Bucket, Key, ExpectedBucketOwner):
        if Key not in self.objects:
            raise self.exceptions.NoSuchKey()
        return {"Body": io.BytesIO(self.objects[Key])}

    def delete_object(self, *, Bucket, Key, ExpectedBucketOwner):
        self.objects.pop(Key, None)

    def transfer(self, url, body=None):
        key = url.split(".com/")[1].split("?")[0]
        if body is not None:
            self.objects[key] = body
        else:
            return self.objects.get(key)


class ExchangeTest(unittest.TestCase):
    def setUp(self):
        path = (
            Path(__file__).resolve().parents[1]
            / "packaging/controller/pilot-exchange.py"
        )
        spec = spec_from_file_location("pilot_bridge", path)
        self.bridge = module_from_spec(spec)
        spec.loader.exec_module(self.bridge)
        self.tmp = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.bridge.ROOT = self.tmp
        self.requests = self.tmp / "mac-requests"
        self.ready = self.tmp / "mac-ready"
        for d in (self.tmp / "requests", self.tmp / "ready", self.requests, self.ready):
            d.mkdir(mode=0o700)
        enroll.device(self.tmp)
        self.public = enroll.read_object(self.tmp / "public.json")
        self.identity = {"Login": "pilot@example.org", "Node": "n2", "UserID": 2}
        self.req = {
            "seat": dict(
                self.identity,
                Slot="miso01",
                Generation="g1",
                IP="10.90.41.133",
                Size="standard",
                Owner="f" * 32,
            ),
            "device": self.public,
            "tailnet": "test-tailnet",
        }
        self.request = self.tmp / "requests/miso01.json"
        self.lease = self.request.with_suffix(".lease")
        self.result = self.tmp / "ready/miso01.json"
        selfservice.publish(self.request, self.req, shared=True)
        self.ts = int(time.time()) - 7
        selfservice.publish(self.lease, self.ts, shared=True)
        self.s3 = FakeS3()
        self.bucket = "miso-workstations-foundation-miso-artifacts-offline"
        self.cfg = exchange.issue(self.s3, self.bucket)
        self.bridge.validate(self.cfg)
        if self._testMethodName != "test_transport":
            self.bridge.transfer = self.s3.transfer

    def receive(self):
        return exchange.receive(
            self.s3,
            self.cfg,
            self.requests,
            self.identity,
            self.public,
            self.req["tailnet"],
        )

    def test_transport(self):
        upload = self.cfg["request"]
        download = self.cfg["ready"]
        request = self.bridge.urllib.request
        with patch.object(request, "build_opener") as factory:
            send = factory.return_value.open
            response = MagicMock(status=200, url=upload)
            response.read.return_value = b""
            send.return_value.__enter__.return_value = response
            self.bridge.transfer(upload, b"hello")
            req = send.call_args.args[0]
            self.assertEqual(req.get_method(), "PUT")
            self.assertEqual(req.data, b"hello")
            self.assertEqual(
                req.headers["X-amz-expected-bucket-owner"], exchange.ACCOUNT
            )
            for status in (403, 404):
                send.side_effect = HTTPError(
                    download, status, "missing", {}, io.BytesIO()
                )
                self.assertIsNone(self.bridge.transfer(download))
                self.assertEqual(send.call_args.args[0].get_method(), "GET")
                with self.assertRaises(HTTPError):
                    self.bridge.transfer(upload, b"test")
            send.side_effect = HTTPError(download, 302, "redirect", {}, io.BytesIO())
            with self.assertRaises(HTTPError):
                self.bridge.transfer(download)

    def test_bridge(self):
        self.assertFalse(self.receive())
        self.assertEqual(self.bridge.poll(self.cfg, None), self.ts)
        self.assertTrue(self.receive())
        self.assertTrue(self.receive())
        self.assertEqual(
            selfservice.read_message(self.requests / "miso01.lease"), self.ts
        )
        self.assertEqual(
            selfservice.read_message(self.requests / "miso01.json"), self.req
        )
        _, guest = enroll.certificate(
            "miso01-g1.internal", [enroll.Usage.SERVER_AUTH], 180
        )
        old = self.tmp / "host"
        old.mkdir()
        enroll.device(old)
        result = {
            "seat": dict(
                self.req["seat"],
                Instance="i-" + "a" * 17,
                DeviceSHA256=enroll.fingerprint(
                    enroll.device_pin(self.public["client_cert_pem"])
                ),
            ),
            "guest_cert_pem": guest.public_bytes(enroll.fmt.Encoding.PEM).decode(),
            "ssh_host_public_key": enroll.read_object(old / "public.json")[
                "ssh_public_key"
            ],
        }
        selfservice.publish(self.ready / "miso01.json", result)
        for _ in range(2):
            exchange.deliver(self.s3, self.cfg, self.requests, self.ready)
        ready_key = self.cfg["prefix"] + "ready"
        original = self.s3.objects[ready_key]
        tampered = json.loads(original)
        tampered["data"]["result"]["seat"]["Node"] = "bad"
        self.s3.objects[ready_key] = json.dumps(tampered).encode()
        with self.assertRaises(ValueError):
            self.bridge.poll(self.cfg, self.ts)
        self.assertFalse(self.result.exists())
        with self.assertRaises(ValueError):
            exchange.deliver(self.s3, self.cfg, self.requests, self.ready)
        self.s3.objects[ready_key] = original
        self.bridge.poll(self.cfg, self.ts)
        self.assertEqual(selfservice.read_message(self.result), result)
        self.assertEqual(self.result.stat().st_mode & 0o777, 0o640)
        with self.assertRaises(FileExistsError):
            self.bridge.install(self.result, {})
        exchange.cleanup(self.s3, self.cfg)
        self.assertFalse(self.s3.objects)

    def test_no_substitution(self):
        self.bridge.poll(self.cfg, None)
        for field, value in (
            ("Login", "another@example.org"),
            ("UserID", 1),
            ("Node", "n3"),
        ):
            with (
                self.subTest(field=field),
                patch.dict(self.identity, {field: value}),
                self.assertRaises(ValueError),
            ):
                self.receive()
        for field in ("ssh_public_key", "client_cert_pem"):
            with (
                patch.dict(self.public, {field: "different"}),
                self.assertRaises(ValueError),
            ):
                self.receive()
        self.assertFalse(any(self.requests.iterdir()))
        self.assertTrue(self.receive())
        changed = dict(self.req, seat=dict(self.req["seat"], Owner="e" * 32))
        selfservice.publish(self.request, changed, shared=True, replace=True)
        self.bridge.poll(self.cfg, None)
        with self.assertRaises(ValueError):
            self.receive()

    def test_no_replay(self):
        self.bridge.poll(self.cfg, None)
        with patch.object(time, "time", return_value=self.ts + 91):
            self.assertFalse(self.receive())
        with (
            patch.object(time, "time", return_value=self.cfg["expires"] + 1),
            self.assertRaises(ValueError),
        ):
            self.receive()
        self.assertFalse(any(self.requests.iterdir()))
        key = self.cfg["prefix"] + "request"
        msg = json.loads(self.s3.objects[key])
        msg["data"]["lease"] += 1
        self.s3.objects[key] = json.dumps(msg).encode()
        with self.assertRaises(ValueError):
            self.receive()

    def test_reject_bad_urls_and_modes(self):
        for url in (
            "http://example.org",
            "https://example.org",
            self.cfg["ready"],
            self.cfg["request"].replace(".com/", ".com@other.com/"),
        ):
            with self.assertRaises(ValueError):
                self.bridge.validate(dict(self.cfg, request=url))
        with self.assertRaises(ValueError):
            exchange.issue(self.s3, self.bucket, ttl=5401)
        with self.assertRaises(ValueError):
            exchange.issue(self.s3, "other-bucket")
        self.request.chmod(0o644)
        with self.assertRaises(ValueError):
            self.bridge.poll(self.cfg, None)
        self.assertFalse(self.s3.objects)
