import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path

import enroll
import renew_reservation as rotation
import test_enroll
from cryptography.hazmat.primitives import serialization as fmt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage


class TestRotation(test_enroll.EnrollmentFixtures):
    def setUp(self):
        super().setUp()
        seat = dict(self.current["Seats"][1], Size="standard", Owner="a" * 32)
        self.claim = {
            "tailnet": "test",
            "seat": {
                k: v for k, v in seat.items() if k not in ("DeviceSHA256", "Instance")
            },
            "device": {
                "client_cert_pem": self.request["previous_cert_pem"],
                "ssh_public_key": enroll.public(Ed25519PrivateKey.generate()),
            },
        }
        _, guest = enroll.certificate("s2-g1.internal", [Usage.SERVER_AUTH], 180)
        self.ready = {
            "seat": seat,
            "guest_cert_pem": guest.public_bytes(fmt.Encoding.PEM).decode(),
            "ssh_host_public_key": enroll.public(Ed25519PrivateKey.generate()),
        }

    def test_only_certificate_and_fingerprint_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / "new"
            originals = {
                "request": self.claim,
                "ready": self.ready,
                "public": self.request,
            }
            args = [
                sys.executable,
                str(Path(rotation.__file__)),
                str(out),
                "--tailnet",
                "test",
            ]
            for name, obj in originals.items():
                enroll.save(root / name, obj)
                args.extend(["--" + name, str(root / name)])
            subprocess.run(args, check=True)
            for name, obj in originals.items():
                self.assertEqual(enroll.read_object(root / name), obj)
            self.assertEqual(
                {p.name for p in out.iterdir()}, {"request.json", "ready.json"}
            )
            self.assertEqual(out.stat().st_mode & 0o777, 0o700)
            claim = enroll.read_object(out / "request.json")
            ready = enroll.read_object(out / "ready.json")
            for p in out.iterdir():
                self.assertEqual(p.stat().st_mode & 0o077, 0)
            self.assertEqual(
                claim,
                dict(
                    self.claim,
                    device=dict(
                        self.claim["device"],
                        client_cert_pem=self.request["client_cert_pem"],
                    ),
                ),
            )
            self.assertEqual(
                ready,
                dict(
                    self.ready,
                    seat=dict(
                        self.ready["seat"], DeviceSHA256=enroll.fingerprint(self.new)
                    ),
                ),
            )
            self.assertNotEqual(
                subprocess.run(args, check=False, capture_output=True).returncode, 0
            )
            with self.assertRaises(ValueError):
                rotation.rotate(claim, ready, self.request, "test")

    def test_mismatch(self):
        other_key = (
            self.cert(0, 30, key=Ed25519PrivateKey.generate())
            .public_bytes(fmt.Encoding.PEM)
            .decode()
        )
        for field, value in (
            ("request.seat.Owner", "b" * 32),
            ("ready.seat.Generation", "g2"),
            ("request.seat.UserID", 3),
            ("ready.seat.UserID", 2.0),
            ("ready.seat.DeviceSHA256", "0" * 64),
            ("request.tailnet", "wrong"),
            ("request.device.client_cert_pem", other_key),
            ("request.device.secret", "never"),
            ("ready.ssh_host_public_key", self.claim["device"]["ssh_public_key"]),
            ("ready.guest_cert_pem", self.request["client_cert_pem"]),
            ("renewal.previous_cert_pem", other_key),
            ("renewal.client_cert_pem", other_key),
            ("renewal.slot", "s1"),
            ("renewal.ssh_public_key", self.ready["ssh_host_public_key"]),
        ):
            with self.subTest(field=field), self.assertRaises(ValueError):
                inputs = copy.deepcopy(
                    {
                        "request": self.claim,
                        "ready": self.ready,
                        "renewal": self.request,
                    }
                )
                *keys, last = field.split(".")
                obj = inputs
                for key in keys:
                    obj = obj[key]
                obj[last] = value
                rotation.rotate(**inputs, tailnet="test")

    def test_no_output_for_unverified_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            enroll.save(root / "request", self.claim)
            enroll.save(root / "ready", self.ready)
            (root / "public").write_text(
                json.dumps(self.request).replace("{", '{"slot":"s2",', 1)
            )
            with self.assertRaises(ValueError):
                rotation.stage(
                    root / "new",
                    root / "request",
                    root / "ready",
                    root / "public",
                    "test",
                )
            self.assertFalse((root / "new").exists())
