import base64
import copy
import json
import subprocess
import sys
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch

import enroll
import pilot
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as fmt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage
from cryptography.x509.oid import NameOID


class TrustTest(unittest.TestCase):
    def test_separate_seats(self):
        with tempfile.TemporaryDirectory() as root:

            def get(path, name):
                return json.loads((path / name).read_bytes())

            def add(n, pins):
                d = Path(root) / str(n)
                d.mkdir()
                enroll.device(d)
                seat = {
                    "Slot": f"seat{n}",
                    "Generation": "g1",
                    "Owner": f"test{n}",
                    "IP": f"10.90.40.{132 + n}",
                    "Size": "standard",
                    "Login": f"test{n}@example.org",
                    "UserID": n,
                    "Node": f"test{n}",
                }
                enroll.prepare(d, seat, get(d, "public.json"), pins)
                return d

            a = add(1, None)
            pins = get(a, "controller-pins.json")
            b = add(2, pins)
            self.assertFalse((b / "relay.json").exists())
            for d in (a, b):
                self.assertEqual(get(d, "client.json")["server_ca_pem"], pins["front"])
                guest = get(d, "guest.json")
                self.assertEqual(
                    base64.b64decode(guest["controller_ca_pem"]).decode(), pins["relay"]
                )
                self.assertEqual(
                    (d / "guest.crt").read_bytes(),
                    base64.b64decode(guest["server_cert_pem"]),
                )
            for name, field in [
                ("guest.json", "server_cert_pem"),
                ("client.json", "ssh_host_public_key"),
                ("seat.json", "DeviceSHA256"),
            ]:
                self.assertNotEqual(get(a, name)[field], get(b, name)[field])
            with self.assertRaises(ValueError):
                add(3, dict(pins, front=pins["relay"]))
            with self.assertRaises(ValueError):
                add(4, dict(pins, relay=pins["relay"] * 2))


class EnrollmentFixtures(unittest.TestCase):
    def setUp(self):
        self.key = Ed25519PrivateKey.generate()
        self.old = self.cert(-31, -1)
        self.new = self.cert(0, 30)
        self.request = {
            "slot": "s2",
            "generation": "g1",
            "previous_cert_pem": self.old.public_bytes(fmt.Encoding.PEM).decode(),
            "client_cert_pem": self.new.public_bytes(fmt.Encoding.PEM).decode(),
        }
        self.current = {
            "Tailnet": "test",
            "ControllerIP": "10.90.40.36",
            "Seats": [
                {
                    "Slot": f"s{n}",
                    "Generation": "g1",
                    "Owner": f"test{n}",
                    "Node": f"node{n}",
                    "IP": f"10.90.40.{132 + n}",
                    "Login": f"test{n}@example.org",
                    "UserID": n,
                    "Instance": f"i-{n:017x}",
                    "Size": "standard",
                    "DeviceSHA256": enroll.fingerprint(self.old)
                    if n == 2
                    else "0" * 64,
                }
                for n in (1, 2)
            ],
        }

    def cert(
        self,
        start,
        end,
        *,
        key=None,
        signer=None,
        purpose=Usage.CLIENT_AUTH,
        host="device.internal",
        extra=False,
    ):
        key = key or self.key
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)])
        now = datetime.now(UTC)
        names = [x509.DNSName(host)]
        if extra:
            names.append(x509.DNSName("extra.internal"))
        return (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .serial_number(x509.random_serial_number())
            .public_key(key.public_key())
            .not_valid_before(now + timedelta(days=start, minutes=-5))
            .not_valid_after(now + timedelta(days=end))
            .add_extension(x509.BasicConstraints(False, None), True)
            .add_extension(x509.SubjectAlternativeName(names), False)
            .add_extension(x509.ExtendedKeyUsage([purpose]), False)
            .sign(signer or key, None)
        )


class PlanTest(EnrollmentFixtures):
    def guest(self, slot, *, start=0, end=180, key=None, **options):
        return self.cert(
            start,
            end,
            key=key or Ed25519PrivateKey.generate(),
            purpose=Usage.SERVER_AUTH,
            host=f"{slot}-g1.internal",
            **options,
        ).public_bytes(fmt.Encoding.PEM)

    def setUp(self):
        super().setUp()
        self.a, self.b = self.current["Seats"]
        self.first = dict(self.current, Seats=[self.a])
        self.ca, self.cb = self.guest("s1"), self.guest("s2")
        self.arn = "arn:aws:ec2:us-east-2:123456789012:instance/"
        self.one = self.arn + self.a["Instance"]
        self.two = self.one + "," + self.arn + self.b["Instance"]

    def test_round_trip_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            initial, added, removed = (
                root / p for p in ("initial", "added", "removed")
            )
            initial.mkdir()
            enroll.save(initial / "config_json", self.first)
            enroll.save(initial / "guest_ca_pem", self.ca)
            enroll.save(initial / "InstanceArns", self.one.encode())
            record = self.b.copy()
            instance = record.pop("Instance")
            enroll.save(root / "seat.json", record)
            enroll.save(root / "guest.crt", self.cb)
            for mode, src, dest in [
                ("add-seat", initial, added),
                ("remove-seat", added, removed),
            ]:
                subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        enroll.__file__,
                        mode,
                        dest,
                        "--current",
                        src,
                        "--seat",
                        root,
                        "--instance-id",
                        instance,
                    ],
                    check=True,
                )
                self.assertEqual(
                    sorted(p.name for p in dest.iterdir()),
                    ["InstanceArns", "config_json", "guest_ca_pem"],
                )
            self.assertEqual(enroll.read_object(added / "config_json"), self.current)
            self.assertEqual((added / "guest_ca_pem").read_bytes(), self.ca + self.cb)
            self.assertEqual((added / "InstanceArns").read_text(), self.two)
            for path in initial.iterdir():
                self.assertEqual(path.read_bytes(), (removed / path.name).read_bytes())

    def test_reviewed_fleet_is_audited_before_cutover(self):
        with tempfile.TemporaryDirectory() as root:
            d = Path(root)
            enroll.save(d / "config_json", self.current)
            enroll.save(d / "guest_ca_pem", self.ca + self.cb)
            enroll.save(d / "InstanceArns", self.two.encode())
            with (
                patch.object(
                    pilot,
                    "verify_controller",
                    return_value=({"StackStatus": "UPDATE_COMPLETE"}, {}),
                ) as controller,
                patch.object(pilot, "verify_protection"),
                patch.object(pilot, "verify_guest") as guest,
            ):
                pilot.audit_controller(d, "g1", "controller")
                controller.assert_called_once_with([self.a, self.b], "g1", "controller")
                self.assertEqual(
                    [c.args[0] for c in guest.call_args_list], [self.a, self.b]
                )
                (d / "InstanceArns").write_text(self.one)
                with self.assertRaises(ValueError):
                    pilot.audit_controller(d, "g1", "controller")
                self.assertEqual(controller.call_count, 1)

    def test_renew_then_remove(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            renewed, retired = d / "renewed", d / "retired"
            enroll.save(d / "config_json", self.current)
            enroll.save(d / "request", self.request)
            cli = [sys.executable, "-B", enroll.__file__]
            subprocess.run(
                cli
                + [
                    "renew",
                    renewed,
                    "--assignment",
                    d / "config_json",
                    "--public",
                    d / "request",
                ],
                check=True,
            )
            enroll.save(renewed / "guest_ca_pem", self.ca + self.cb)
            enroll.save(renewed / "InstanceArns", self.two.encode())
            enroll.save(renewed / "guest.crt", self.cb)
            with self.assertRaises(ValueError):
                enroll.plan(
                    enroll.read_object(renewed / "config_json"),
                    self.ca + self.cb,
                    self.two,
                    self.b,
                    self.cb,
                    remove=True,
                )
            subprocess.run(
                cli
                + [
                    "remove-seat",
                    retired,
                    "--current",
                    renewed,
                    "--seat",
                    renewed,
                    "--instance-id",
                    self.b["Instance"],
                ],
                check=True,
            )
            self.assertEqual(enroll.read_object(retired / "config_json"), self.first)
            self.assertEqual((retired / "guest_ca_pem").read_bytes(), self.ca)
            self.assertEqual((retired / "InstanceArns").read_text(), self.one)

    def test_invalid_baselines_and_stale_removals(self):
        both = self.ca + self.cb
        for cfg, bundle, arns, seat, cert in [
            (self.first, self.ca, self.one, self.a, self.ca),
            (
                self.current,
                both,
                self.two,
                dict(self.b, DeviceSHA256="a" * 64),
                self.cb,
            ),
            (
                self.current,
                both,
                self.two,
                dict(self.b, Instance=self.a["Instance"]),
                self.cb,
            ),
            (self.current, both, self.two, self.b, self.guest("s2")),
            (self.current, self.ca, self.two, self.b, self.cb),
            (self.current, both + self.ca, self.two, self.b, self.cb),
            (self.current, self.cb + self.ca, self.two, self.b, self.cb),
            (self.current, both, self.one, self.b, self.cb),
            (
                self.current,
                both,
                ",".join(reversed(self.two.split(","))),
                self.b,
                self.cb,
            ),
        ]:
            with self.assertRaises(ValueError):
                enroll.plan(cfg, bundle, arns, seat, cert, remove=True)
        for invalid in [
            None,
            {},
            dict(self.first, Seats=[dict(self.a, Instance=None)]),
            dict(self.first, Seats=[self.a, self.a]),
        ]:
            with self.assertRaises(ValueError):
                enroll.validate_config(invalid)

    def test_guest_pins(self):
        key = Ed25519PrivateKey.generate()
        expired = self.guest("s2", start=-181, end=-1)
        enroll.validate_inventory(self.current, self.ca + self.cb, self.two)
        with self.assertRaises(ValueError):
            enroll.validate_inventory(self.current, self.ca + expired, self.two)
        with self.assertRaises(ValueError):
            enroll.validate_inventory(self.current, self.cb + self.ca, self.two)
        with self.assertRaises(ValueError):
            enroll.validate_inventory(self.current, self.ca + self.cb, self.two + ",*")
        for cert in [
            expired,
            self.ca,
            self.cb + b" ",
            self.guest("s2", end=181),
            self.guest("s2", extra=True),
            self.guest("s2", key=key),
        ]:
            with self.assertRaises(ValueError):
                enroll.plan(
                    self.first,
                    self.guest("s1", key=key),
                    self.one,
                    self.b,
                    cert,
                    remove=False,
                )
        for entry in [
            self.a,
            dict(self.b, DeviceSHA256=self.a["DeviceSHA256"]),
            dict(self.b, Node=self.a["Node"]),
        ]:
            with self.assertRaises(ValueError):
                enroll.plan(self.first, self.ca, self.one, entry, self.cb, remove=False)
        self.assertEqual(
            enroll.plan(
                self.current, self.ca + expired, self.two, self.b, expired, remove=True
            ),
            (self.first, self.ca, self.one),
        )
        with self.assertRaises(ValueError):
            enroll.plan(
                self.current, self.ca + expired, self.two, self.a, self.ca, remove=True
            )


class RenewalTest(EnrollmentFixtures):
    def test_renew_cli(self):
        with tempfile.TemporaryDirectory() as root:
            path = Path(root)
            dest, cfg, req = path / "candidate", path / "before", path / "request"
            cfg.write_text(json.dumps(self.current))
            req.write_text(json.dumps(self.request))
            cmd = [
                sys.executable,
                "-B",
                enroll.__file__,
                "renew",
                dest,
                "--assignment",
                cfg,
                "--public",
                req,
            ]
            subprocess.run(cmd, check=True)
            self.assertEqual(
                sorted(p.name for p in dest.iterdir()), ["config_json", "seat.json"]
            )
            expected = copy.deepcopy(self.current)
            expected["Seats"][1]["DeviceSHA256"] = enroll.fingerprint(self.new)
            self.assertEqual(json.loads((dest / "config_json").read_bytes()), expected)
            updated = enroll.read_object(dest / "seat.json")
            self.assertEqual(updated, expected["Seats"][1])
            self.assertEqual(cfg.read_text(), json.dumps(self.current))
            self.assertEqual(req.read_text(), json.dumps(self.request))
            with self.assertRaises(ValueError):
                enroll.renew(expected, self.request)
            req.write_text('{"slot":"s2",' + json.dumps(self.request)[1:])
            cmd[4] = path / "rejected"
            self.assertEqual(
                subprocess.run(cmd, capture_output=True, check=False).returncode, 2
            )
            self.assertFalse((path / "rejected").exists())

    def test_mismatch_and_duplicates(self):
        for fields in [
            {"slot": "s1"},
            {"generation": "g2"},
            {"unexpected": "extra"},
        ]:
            with self.assertRaises(ValueError):
                enroll.renew(self.current, dict(self.request, **fields))
        for fields in [
            {"Slot": "s2"},
            {"DeviceSHA256": enroll.fingerprint(self.old)},
            {"DeviceSHA256": enroll.fingerprint(self.new)},
            {"Node": "node2"},
        ]:
            current = copy.deepcopy(self.current)
            current["Seats"][0].update(fields)
            with self.assertRaises(ValueError):
                enroll.renew(current, self.request)

    def test_invalid_certs(self):
        other = Ed25519PrivateKey.generate()
        for cert in [
            self.cert(0, 30, key=other),
            self.cert(0, 30, signer=other),
            self.cert(0, 31),
            self.cert(1, 10),
            self.cert(-5, -1),
            self.cert(0, 30, purpose=Usage.SERVER_AUTH),
            self.cert(0, 30, extra=True),
        ]:
            with self.assertRaises((ValueError, InvalidSignature)):
                enroll.renew(
                    self.current,
                    dict(
                        self.request,
                        client_cert_pem=cert.public_bytes(fmt.Encoding.PEM).decode(),
                    ),
                )
        for cert in [
            self.cert(-1, 29, signer=other),
            self.cert(-3, -1, extra=True),
            self.new,
        ]:
            current = copy.deepcopy(self.current)
            current["Seats"][1]["DeviceSHA256"] = enroll.fingerprint(cert)
            with self.assertRaises((ValueError, InvalidSignature)):
                enroll.renew(
                    current,
                    dict(
                        self.request,
                        previous_cert_pem=cert.public_bytes(fmt.Encoding.PEM).decode(),
                    ),
                )


if __name__ == "__main__":
    unittest.main()
