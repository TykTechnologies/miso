"""Offline checks for the build and enrollment guardrails. Never call AWS."""
import base64
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import tarfile
import unittest
from unittest.mock import call, patch

IMAGE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(IMAGE))
import enroll
import pipeline


class BuildTest(unittest.TestCase):
    def setUp(self):
        self.instance = "i-" + "0" * 17
        self.host = {
            "InstanceId": self.instance, "Architecture": "x86_64",
            "State": {"Name": "running"}, "InstanceInitiatedShutdownBehavior": "stop",
            "Tags": [{"Key": "MisoWorkstation", "Value": "synthetic"},
                     {"Key": "MisoSlot", "Value": "builder"},
                     {"Key": "MisoOwner", "Value": "validation-only"}],
            "RootDeviceName": "/dev/xvda", "HibernationOptions": {"Configured": False},
            "BlockDeviceMappings": [{"DeviceName": "/dev/xvda"}], "MetadataOptions": {"HttpTokens": "required"},
        }

    def test_build_host_must_be_disposable(self):
        pipeline.validate_host(self.host, self.instance)
        for key, value in [
                ("Tags", []), ("State", {"Name": "stopped"}), ("PublicIpAddress", "192.0.2.1"),
                ("InstanceId", "i-" + "1" * 17), ("Architecture", "arm64"),
                ("BlockDeviceMappings", [{}, {}]), ("MetadataOptions", {"HttpTokens": "optional"}),
                ("HibernationOptions", {"Configured": True}), ("HibernationOptions", {}),
                ("RootDeviceName", "/dev/sdf"), ("InstanceInitiatedShutdownBehavior", "terminate")]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                pipeline.validate_host(dict(self.host, **{key: value}), self.instance)

    def test_builder_and_candidate_must_match_single_encrypted_root(self):
        root = {"Encrypted": True, "Size": 500, "VolumeType": "gp3"}
        pipeline.validate_root(root)
        for change in ({"Size": 128}, {"Encrypted": False}, {"VolumeType": "gp2"}):
            with self.assertRaises(ValueError):
                pipeline.validate_root(dict(root, **change))

        ebs = {"VolumeSize": 500, "VolumeType": "gp3", "SnapshotId": "snap-test", "Encrypted": True}
        disk = {"DeviceName": "/dev/xvda", "Ebs": ebs}
        image = {"ImageId": "ami-test", "Public": False, "RootDeviceName": "/dev/xvda",
                 "BlockDeviceMappings": [disk],
                 "Tags": [{"Key": "MisoDiskLayout", "Value": "root-500-v1"},
                          {"Key": "MisoBuildSha256", "Value": "abc"}]}
        pipeline.validate_candidate(image, "ami-test", "abc")
        for change in ({"Public": True}, {"Tags": []}, {"Tags": image["Tags"][1:]},
                       {"ImageId": "ami-other"}, {"BlockDeviceMappings": [disk, disk]},
                       {"BlockDeviceMappings": [dict(disk, DeviceName="/dev/sdf")]}):
            with self.assertRaises(ValueError):
                pipeline.validate_candidate(dict(image, **change), "ami-test", "abc")
        for change in ({"Encrypted": False}, {"VolumeType": "gp2"}, {"VolumeSize": 128}, {"SnapshotId": ""}):
            with self.assertRaises(ValueError):
                altered = dict(disk, Ebs=dict(ebs, **change))
                pipeline.validate_candidate(dict(image, BlockDeviceMappings=[altered]), "ami-test", "abc")

    def test_seal_requires_exact_payload(self):
        sha = "a" * 64
        marker = f"MISO_IMAGE_SEALED {sha}\n"
        with patch.object(pipeline, "aws") as cli:
            for response in (marker, base64.b64encode(marker.encode()).decode()):
                cli.return_value = {"Output": response}
                self.assertTrue(pipeline.sealed(self.instance, sha))
                self.assertFalse(pipeline.sealed(self.instance, "b" * 64))
            cli.return_value = {}
            self.assertFalse(pipeline.sealed(self.instance, sha))

    @patch.object(pipeline.time, "sleep")
    def test_running_seal_survives_stale_stopped_console(self, sleep):
        def sample(state, reason="Client.InstanceInitiatedShutdown", launch="first", disk="root"):
            host = dict(self.host, LaunchTime=launch, State={"Name": state}, StateReason={"Code": reason},
                        BlockDeviceMappings=[{"Ebs": {"VolumeId": disk}}])
            return {"Reservations": [{"Instances": [host]}]}

        run = sample("running")
        stop = sample("stopped")
        marker = {"Output": "MISO_IMAGE_SEALED " + "a" * 64}
        stale = {"Output": None}
        def wait(*answers):
            with patch.object(pipeline, "aws", side_effect=answers):
                pipeline.wait_for_seal(self.instance, "a" * 64, "first", "root")

        wait(run, marker, sample("stopping"), stop)
        wait(run, stale, stop, marker)
        for changed in (sample("stopped", reason="Client.UserInitiatedShutdown"),
                        sample("stopped", launch="second"), sample("stopped", disk="other")):
            with self.assertRaises(ValueError):
                wait(run, marker, changed)
        with self.assertRaises(TimeoutError):
            wait(*([stop, stale] * 90))
        with self.assertRaises(TimeoutError):
            wait(run, marker, *([run] * 89))

    def test_upstreams_pinned(self):
        files = set()
        for line in (IMAGE / "assets.sha256").read_text().splitlines():
            if line.startswith("#"):
                continue
            digest, url = line.split()
            self.assertRegex(digest, r"^[a-f0-9]{64}$")
            self.assertRegex(url, r"^https://[^?\s]+$")
            self.assertNotIn(Path(url).name, files)
            files.add(Path(url).name)
        self.assertTrue({"kubectl", "herdr-linux-x86_64", "kind-linux-amd64"} <= files)
        for ref in (IMAGE / "images.lock").read_text().splitlines():
            self.assertRegex(ref, r"^[a-z0-9./-]+:[a-z0-9.-]+@sha256:[a-f0-9]{64}$")

    def test_site_scripts_are_reviewable_and_part_of_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            site = root / "image/site"
            site.mkdir(parents=True)
            archive = root / "payload.tar"
            (root / "miso-guest").write_bytes(b"test")
            with patch.object(pipeline, "ROOT", root), patch.object(pipeline, "FILES", ()), \
                    patch.object(pipeline, "GUEST", ()), patch.object(subprocess, "run"):
                with self.assertRaises(ValueError):
                    pipeline.payload(archive)
                (site / "install.sh").write_text("true")
                initial = pipeline.payload(archive)
                (site / "sample.sh").write_text("true")
                self.assertNotEqual(initial, pipeline.payload(archive))
                with tarfile.open(archive) as contents:
                    self.assertIn("site/sample.sh", contents.getnames())
                (site / "secret.env").touch()
                with self.assertRaises(ValueError):
                    pipeline.payload(archive)
                (site / "secret.env").unlink()
                (site / "link.sh").symlink_to(site / "sample.sh")
                with self.assertRaises(ValueError):
                    pipeline.payload(archive)

    def test_payload_excludes_personal_state(self):
        for name in pipeline.FILES + pipeline.GUEST:
            self.assertTrue(re.fullmatch(r"[a-z0-9.-]+", name))
            self.assertFalse(name.startswith("."))
        self.assertNotIn("tests", pipeline.FILES)


class EnrollmentTest(unittest.TestCase):
    def setUp(self):
        self.arn = (f"arn:aws:secretsmanager:{enroll.REGION}:{enroll.ACCOUNT}:"
                    "secret:miso-workstations/test/r2/bootstrap-a1b2c3")
        self.env = {"MISO_SLOT": "test", "MISO_REGION": enroll.REGION, "MISO_GENERATION": "r2",
                    "MISO_PRIVATE_IP": "10.111.22.132", "MISO_CONTROLLER_IP": "10.111.22.36",
                    "MISO_ENROLLMENT_ARN": self.arn}
        self.meta = {"accountId": enroll.ACCOUNT, "region": enroll.REGION,
                     "privateIp": "10.111.22.132", "instanceId": "i-" + "a" * 17}

    def test_default_policy(self):
        config = enroll.verify_assignment(self.env, self.meta)
        self.assertEqual(config["network_cidr"], "10.111.22.0/24")
        self.assertFalse(config["auto"])
        self.assertNotIn("MISO_ENROLLMENT_ARN", config)

    def test_wrong_generation_and_relay_denied(self):
        for key, value in [("MISO_SLOT", "other"), ("MISO_GENERATION", "r1"),
                           ("MISO_PRIVATE_IP", "10.111.22.133"), ("MISO_REGION", "us-east-1"),
                           ("MISO_CONTROLLER_IP", "10.111.22.52"), ("MISO_CONTROLLER_IP", "10.111.23.36"),
                           ("MISO_ENROLLMENT_ARN", self.arn + "/other")]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                enroll.verify_assignment(dict(self.env, **{key: value}), self.meta)
        for key, value in [("instanceId", "i-invalid"), ("region", "us-west-2"), ("accountId", "0" * 12)]:
            with self.subTest(key=key), self.assertRaises(ValueError):
                enroll.verify_assignment(self.env, dict(self.meta, **{key: value}))

    def test_invalid_ssh_or_policy_fails_before_any_write(self):
        config = enroll.verify_assignment(self.env, self.meta)
        defaults = {"controller_ip": config["controller_ip"], "ssh_public_key": "ssh-ed25519 YWJj"}
        with patch.object(enroll, "write") as save:
            for key, value in [("controller_ip", "10.11.12.36"), ("auto", 1), ("auto", "false"),
                               ("ssh_public_key", "ssh-ed25519 YWJj\nssh-ed25519 YWJj"),
                               ("ssh_public_key", 'command="touch injected" ssh-ed25519 YWJj')]:
                with self.subTest(key=key), self.assertRaises(ValueError):
                    enroll.install(config.copy(), dict(defaults, **{key: value}), "test-r2", self.arn)
                save.assert_not_called()

    def test_no_access_during_enrollment_or_outage(self):
        with tempfile.TemporaryDirectory() as tmp, patch.object(enroll, "ROOT", Path(tmp)), \
                patch.object(enroll.os, "getuid", return_value=0), patch.object(enroll.os, "umask"), \
                patch.object(enroll.sys, "argv", ["enroll", "admit"]), patch.object(enroll, "secret") as get, \
                patch.object(enroll, "run") as run, patch("builtins.print") as log:
            marker = Path(tmp) / "enrollment.arn"
            marker.write_text(self.arn)
            for rc, error in [(0, b""), (1, b"timeout"), (255, b"proxy down"),
                              (1, b"(ResourceNotFoundException)")]:
                get.return_value = subprocess.CompletedProcess([], rc, b"sentinel", error)
                with self.assertRaises(ValueError):
                    enroll.main()
                run.assert_not_called()
                log.assert_not_called()
                self.assertTrue(marker.exists())
            get.return_value = subprocess.CompletedProcess([], 254, b"", b"(AccessDeniedException)")
            calls = [
                call("systemctl", "is-active", "miso-guest.service"),
                call("/usr/sbin/sshd", "-t"),
                call("systemctl", "unmask", "sshd.service"),
                call("systemctl", "enable", "--now", "sshd.service"),
                call("systemctl", "is-active", "sshd.service"),
            ]
            for i in range(len(calls)):
                run.reset_mock()
                run.side_effect = [None] * i + [RuntimeError(), None]
                with self.assertRaises(RuntimeError):
                    enroll.main()
                expected = calls[:i + 1]
                if i >= 2:
                    expected.append(call("systemctl", "mask", "--now", "sshd.service"))
                self.assertEqual(run.call_args_list, expected)
                self.assertTrue(marker.exists())
                log.assert_not_called()
            run.reset_mock(side_effect=True)
            enroll.main()
            self.assertEqual(run.call_args_list, calls)
            self.assertFalse(marker.exists())
            log.assert_called_once_with("MISO_SSH_ADMITTED")


if __name__ == "__main__":
    unittest.main()
