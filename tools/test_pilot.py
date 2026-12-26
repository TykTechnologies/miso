import json
import tempfile
import unittest
from copy import deepcopy
from pathlib import Path
from unittest.mock import Mock, patch

import enroll
import pilot
import selfservice


class ControllerTest(unittest.TestCase):
    def setUp(self):
        self.instance = "i-" + "1" * 17
        self.guest = "i-" + "2" * 17
        self.seat = {
            "Slot": "test1",
            "Generation": "g1",
            "Size": "standard",
            "Owner": "test-owner",
            "IP": "10.90.40.132",
        }
        role = f"arn:aws:iam::{pilot.ACCOUNT}:role/controller"
        profile = f"arn:aws:iam::{pilot.ACCOUNT}:instance-profile/profile"
        self.params = {
            "Generation": "c1",
            "Bootstrap": "open",
            "InstallOperatorAgent": "enabled",
            "OperatorDiagnostics": "enabled",
            "InstanceArns": f"arn:aws:ec2:{pilot.REGION}:{pilot.ACCOUNT}:instance/{self.guest}",
        }
        self.controller = {
            "StackName": pilot.CONTROLLER,
            "StackId": "stack-1",
            "StackStatus": "CREATE_COMPLETE",
            "EnableTerminationProtection": True,
            "Tags": pilot.tags({"Project": pilot.PROJECT}),
            "Outputs": [
                {"OutputKey": "InstanceId", "OutputValue": self.instance},
                {"OutputKey": "ControllerRoleArn", "OutputValue": role},
                {"OutputKey": "RelayIp", "OutputValue": "10.90.40.36"},
            ],
        }
        self.host = {
            "InstanceId": self.instance,
            "PrivateIpAddress": "10.90.40.36",
            "IamInstanceProfile": {"Arn": profile},
            "Tags": pilot.tags(
                {
                    "Project": pilot.PROJECT,
                    "MisoGeneration": "c1",
                    "MisoWorkstation": "controller",
                    "aws:cloudformation:stack-id": "stack-1",
                }
            ),
        }
        self.cf, self.ec2, self.iam, self.ssm, self.s3 = [Mock() for _ in range(5)]
        self.managed = {
            "InstanceId": self.guest,
            "PrivateIpAddress": self.seat["IP"],
            "Tags": pilot.tags(
                {
                    "Project": pilot.PROJECT,
                    "MisoWorkstation": "managed",
                    "aws:cloudformation:stack-id": "guest-stack",
                    **{
                        "Miso" + k: self.seat[k] for k in ("Owner", "Slot", "Generation")
                    },
                }
            ),
        }

        def describe(InstanceIds):
            host = {self.instance: self.host, self.guest: self.managed}[InstanceIds[0]]
            return {"Reservations": [{"OwnerId": pilot.ACCOUNT, "Instances": [host]}]}

        self.ec2.describe_instances.side_effect = describe
        self.image = {
            "ImageId": "ami-test",
            "State": "available",
            "Architecture": "x86_64",
            "RootDeviceType": "ebs",
            "Name": "al2023-ami-2023.12.20261219.0-kernel-6.18-x86_64",
        }
        self.ec2.describe_images.return_value = {"Images": [self.image]}
        self.iam.get_instance_profile.return_value = {
            "InstanceProfile": {"Arn": profile, "Roles": [{"Arn": role}]}
        }
        self.iam.get_role.return_value = {
            "Role": {
                "Arn": role,
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": {"Service": "ec2.amazonaws.com"},
                            "Action": "sts:AssumeRole",
                        }
                    ],
                },
            }
        }
        self.iam.list_role_policies.return_value = {
            "IsTruncated": False,
            "PolicyNames": ["WakeApprovedWorkstations"],
        }
        self.iam.list_attached_role_policies.return_value = {
            "IsTruncated": False,
            "AttachedPolicies": [],
        }
        self.iam.get_role_policy.return_value = {
            "PolicyDocument": pilot.wake_policy(self.params["InstanceArns"])
        }
        self.ssm.describe_instance_information.return_value = {
            "InstanceInformationList": []
        }
        self.cf.update_stack.side_effect = self.update
        self.enterContext(patch.multiple(pilot, cf=self.cf, ec2=self.ec2, create=True))
        self.enterContext(patch.object(pilot, "stack", side_effect=self.stack))
        self.enterContext(
            patch.object(
                pilot,
                "connect",
                side_effect={
                    "iam": self.iam,
                    "ssm": self.ssm,
                    "s3": self.s3,
                }.__getitem__,
            )
        )
        self.enterContext(patch.object(pilot.time, "sleep", side_effect=AssertionError))

    def stack(self, name):
        if name == pilot.PROJECT + "-test1-g1":
            return {
                "StackId": "guest-stack",
                "StackStatus": "UPDATE_COMPLETE",
                "EnableTerminationProtection": True,
                "Outputs": [{"OutputKey": "InstanceId", "OutputValue": self.guest}],
                "Parameters": [
                    {"ParameterKey": k, "ParameterValue": v}
                    for k, v in {
                        "Slot": "test1",
                        "Generation": "g1",
                        "Size": "standard",
                        "Owner": "test-owner",
                        "HostOctet": "132",
                        "Enrollment": "closed",
                    }.items()
                ],
            }
        if name == pilot.FOUNDATION:
            return {"Outputs": [{"OutputKey": "BucketName", "OutputValue": "test"}]}
        self.assertIn(name, [pilot.CONTROLLER, "stack-1"])
        return dict(
            deepcopy(self.controller),
            Parameters=[
                {"ParameterKey": k, "ParameterValue": v} for k, v in self.params.items()
            ],
        )

    def update(self, **kwargs):
        self.assertTrue(kwargs["UsePreviousTemplate"])
        self.assertEqual(kwargs["StackName"], "stack-1")
        for p in kwargs["Parameters"]:
            k = p["ParameterKey"]
            if p.get("UsePreviousValue"):
                self.assertNotIn("ParameterValue", p)
            else:
                self.assertEqual(
                    p["ParameterValue"],
                    {"Bootstrap": "closed", "OperatorDiagnostics": "disabled"}[k],
                )
                self.params[k] = p["ParameterValue"]
        self.controller["StackStatus"] = "UPDATE_COMPLETE"

    def finish(self):
        pilot.finalize_controller(self.seat, "c1", self.instance)

    def test_team_read_only_controller_grant(self):
        import team_infra

        with selfservice.team():
            bucket = "sample-bucket"
            self.params.update(
                InstanceArns="none",
                Generation="teamc1",
                PerimeterStack=pilot.PERIMETER,
                BucketName=bucket,
                Bootstrap="closed",
                OperatorDiagnostics="disabled",
            )
            self.host["PrivateIpAddress"] = "10.90.41.37"
            self.host["SecurityGroups"] = [{"GroupId": "sg-relay"}]
            next(t for t in self.host["Tags"] if t["Key"] == "MisoGeneration")[
                "Value"
            ] = "teamc1"
            self.controller["StackName"] = pilot.CONTROLLER
            self.controller["Outputs"][-1]["OutputValue"] = "10.90.41.37"
            self.iam.get_role_policy.return_value["PolicyDocument"] = (
                team_infra.wake_policy(bucket)
            )
            self.enterContext(
                patch.object(
                    pilot,
                    "team_network",
                    return_value={
                        "BucketName": bucket,
                        "RelaySecurityGroupId": "sg-relay",
                    },
                )
            )
            pilot.verify_controller([], "teamc1", self.instance)
            for target, changes in [
                (self.params, {"BucketName": "other-bucket"}),
                (self.params, {"InstanceArns": "*"}),
                (self.host, {"PrivateIpAddress": "10.90.41.36"}),
                (self.host, {"SecurityGroups": [{"GroupId": "sg-other"}]}),
                (self.iam.get_role_policy.return_value, {"PolicyDocument": {}}),
            ]:
                with patch.dict(target, changes), self.assertRaises(ValueError):
                    pilot.verify_controller([], "teamc1", self.instance)
            with self.assertRaises(ValueError):
                pilot.finalize_controller(None, "teamc1", self.instance)
            with self.assertRaises(ValueError):
                pilot.close(self.stack(pilot.CONTROLLER), InstanceArns="*")
            with self.assertRaises(ValueError), selfservice.team():
                self.fail()
            self.cf.update_stack.assert_not_called()
        self.assertEqual(pilot.CONTROLLER, "miso-workstations-controller")
        self.assertFalse(enroll.TEAM)

    def test_isolated_controller_no_wake_until_verified_guest(self):
        with self.assertRaises(ValueError):
            pilot.guest_arns([])
        with self.assertRaises(ValueError):
            pilot.wake_policy("none")
        self.enterContext(
            selfservice.first_seat(user_id=2, login="pilot@example.org", node="n2")
        )
        directory = Path(self.enterContext(tempfile.TemporaryDirectory()))
        enroll.prepare_controller(directory)
        relay = directory / "relay.json"
        body = enroll.read_object(relay)
        self.assertEqual(body["guest_ca_pem"], "")
        pins = enroll.read_object(directory / "controller-pins.json")
        self.assertEqual(enroll.encode(pins["front"].encode()), body["server_cert_pem"])
        self.assertEqual(enroll.encode(pins["relay"].encode()), body["client_cert_pem"])
        cfg = {
            "ControllerIP": "10.90.41.36",
            "Tailnet": "tailnet-id",
            "Seats": [],
            "Enrollment": {"Pool": [enroll.FIRST_SLOT], "Pilot": enroll.FIRST_SEAT},
        }
        body["config_json"] = enroll.encode(json.dumps(cfg).encode())
        relay.write_text(json.dumps(body))
        self.params.update(
            InstanceArns="none", Generation="misoc1", PerimeterStack=pilot.PERIMETER
        )
        self.host["PrivateIpAddress"] = cfg["ControllerIP"]
        next(t for t in self.host["Tags"] if t["Key"] == "MisoGeneration")["Value"] = (
            "misoc1"
        )
        self.controller["StackName"] = pilot.CONTROLLER
        self.controller["Outputs"][-1]["OutputValue"] = cfg["ControllerIP"]
        self.iam.get_role_policy.return_value["PolicyDocument"] = pilot.wake_policy(
            "none"
        )
        self.assertEqual(
            [s["Action"] for s in pilot.wake_policy("none")["Statement"]],
            ["cloudwatch:PutMetricData", "ec2:DescribeInstances"],
        )
        archive = directory / "test.tar.gz"
        archive.write_bytes(b"test archive")
        with (
            patch.object(pilot, "create", return_value="stack-1") as create,
            patch.object(pilot, "check_console"),
        ):
            pilot.launch_controller(
                directory,
                None,
                archive,
                "ami-test",
                "tailnet-id",
                "misoc1",
                diagnostics=True,
            )
            name, _, params, _, _ = create.call_args.args
            self.assertEqual(name, "miso-workstations-controller-miso")
            self.assertEqual(params["InstanceArns"], "none")
            self.assertEqual(
                params["PerimeterStack"], "miso-workstations-perimeter-miso"
            )
            self.assertEqual(self.params["Bootstrap"], "closed")
            pilot.finalize_controller(None, "misoc1", self.instance)
            self.assertEqual(self.params["OperatorDiagnostics"], "disabled")
            with (
                patch.dict(self.params, PerimeterStack="miso-workstations-perimeter"),
                self.assertRaises(ValueError),
            ):
                pilot.verify_controller([], "misoc1", self.instance)
            self.iam.get_role_policy.return_value["PolicyDocument"] = pilot.wake_policy(
                f"arn:aws:ec2:us-east-2:{pilot.ACCOUNT}:instance/{self.guest}"
            )
            with self.assertRaisesRegex(ValueError, "permissions"):
                pilot.verify_controller([], "misoc1", self.instance)

    def test_launch_requires_opt_in(self):
        for args, expected in [((), "disabled"), ((True,), "enabled")]:
            self.params.update(
                Bootstrap="open",
                InstallOperatorAgent=expected,
                OperatorDiagnostics=expected,
            )
            self.ssm.reset_mock()
            with (
                patch.object(Path, "read_bytes", return_value=b"{}"),
                patch.object(pilot, "create", return_value="stack-1") as create,
                patch.object(pilot, "check_console"),
            ):
                pilot.launch_controller(
                    Path("."), self.seat, Path("bundle"), "ami-test", "net", "c1", *args
                )
            params = create.call_args.args[2]
            self.assertEqual(params["OperatorDiagnostics"], expected)
            self.assertEqual(params["InstallOperatorAgent"], expected)
            self.assertEqual(self.params["Bootstrap"], "closed")
            self.assertEqual(self.params["OperatorDiagnostics"], expected)
            self.assertEqual(self.ssm.describe_instance_information.called, not args)
            self.controller["StackStatus"] = "CREATE_COMPLETE"

    def test_wrong_controller_image_fails_before_upload(self):
        with (
            patch.dict(self.image, Name="not-al2023"),
            self.assertRaisesRegex(ValueError, "Amazon Linux"),
        ):
            pilot.launch_controller(
                Path("."), self.seat, Path("bundle"), "ami-test", "net", "c1"
            )
        self.ec2.describe_images.assert_called_once_with(
            Owners=["amazon"], ImageIds=["ami-test"]
        )
        self.s3.put_object.assert_not_called()

    def test_reassigned_or_public_guest_is_rejected(self):
        for change in [
            {"PublicIpAddress": "192.0.2.9"},
            {"Tags": []},
            {"PrivateIpAddress": "10.90.40.134"},
        ]:
            with (
                patch.dict(self.managed, change),
                self.assertRaisesRegex(ValueError, "guest instance"),
            ):
                self.finish()
        self.cf.update_stack.assert_not_called()

    def test_quota_includes_second_page(self):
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
        fake = {"Tags": pilot.tags({"MisoWorkstation": "synthetic"})}
        self.ec2.get_paginator.return_value.paginate.return_value = [
            {"Reservations": [{"Instances": [fake] * n}]} for n in [3, 2]
        ]
        with self.assertRaisesRegex(ValueError, "pilot full"):
            pilot.deploy_guest(Path("."), self.seat, "ami-test", 250)

    def test_finalize_is_idempotent(self):
        self.finish()
        self.finish()
        self.cf.update_stack.assert_called_once()
        self.assertEqual(self.params["InstallOperatorAgent"], "enabled")
        self.assertEqual(self.params["OperatorDiagnostics"], "disabled")
        self.assertEqual(self.params["Bootstrap"], "closed")
        self.assertEqual(
            [c[0] for c in self.ssm.method_calls], ["describe_instance_information"] * 2
        )

    def test_wrong_assignment(self):
        with self.assertRaises(ValueError):
            pilot.finalize_controller(
                dict(self.seat, Owner="other"), "c1", self.instance
            )
        with self.assertRaises(ValueError):
            pilot.finalize_controller(self.seat, "c2", self.instance)
        with self.assertRaises(ValueError):
            pilot.finalize_controller(self.seat, "c1", self.guest)
        with (
            patch.dict(self.params, InstanceArns="another"),
            self.assertRaises(ValueError),
        ):
            self.finish()
        with (
            patch.dict(self.host, PrivateIpAddress="10.90.40.132"),
            self.assertRaises(ValueError),
        ):
            self.finish()
        self.cf.update_stack.assert_not_called()

    def test_interrupted_enrollment_closes_grants(self):
        with (
            patch.object(pilot, "check_console", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            pilot.install_controller("stack-1", self.seat, "c1", "sha", True)
        self.assertEqual(self.params["OperatorDiagnostics"], "disabled")
        self.assertEqual(self.params["Bootstrap"], "closed")
        self.finish()
        self.cf.update_stack.assert_called_once()

    def test_lost_update_reply(self):
        def interrupted(**kwargs):
            self.update(**kwargs)
            raise TimeoutError

        self.cf.update_stack.side_effect = interrupted
        with self.assertRaises(TimeoutError):
            self.finish()
        self.finish()
        self.cf.update_stack.assert_called_once()

    def test_update_rollback_is_not_success(self):
        st = self.stack("stack-1")
        self.cf.update_stack.side_effect = None
        self.controller["StackStatus"] = "UPDATE_ROLLBACK_COMPLETE"
        with self.assertRaisesRegex(RuntimeError, "UPDATE_ROLLBACK_COMPLETE"):
            pilot.close(st, Bootstrap="closed")
        pilot.stack.assert_called_once_with("stack-1")

    def test_recover_after_rollback(self):
        def interrupt(_instance, _marker):
            self.controller["StackStatus"] = "UPDATE_ROLLBACK_IN_PROGRESS"
            raise KeyboardInterrupt

        def settle(_seconds):
            self.controller["StackStatus"] = "UPDATE_ROLLBACK_COMPLETE"

        pilot.time.sleep.side_effect = settle
        with (
            patch.object(pilot, "check_console", side_effect=interrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            pilot.install_controller("stack-1", self.seat, "c1", "sha", True)
        pilot.time.sleep.assert_called_once()
        self.assertEqual(self.params["Bootstrap"], "closed")
        self.assertEqual(self.params["OperatorDiagnostics"], "disabled")

    def test_interrupted_without_outputs(self):
        del self.controller["Outputs"]
        with self.assertRaisesRegex(RuntimeError, "cleanup unconfirmed") as failure:
            pilot.install_controller("stack-1", self.seat, "c1", "sha", True)
        self.assertIn("lacks controller outputs", str(failure.exception.__cause__))
        self.cf.update_stack.assert_not_called()

    def test_two_seat_iam_and_revocation(self):
        self.params.update(Bootstrap="closed", OperatorDiagnostics="disabled")
        a = dict(self.seat, Instance=self.guest)
        b = dict(
            a,
            Slot="test2",
            IP="10.90.40.133",
            Instance="i-" + 17 * "3",
            Owner="second",
        )
        single = self.params["InstanceArns"]
        both = single + "," + single.replace(self.guest, b["Instance"])

        def generation(seat):
            return (
                {
                    "Outputs": [
                        {"OutputKey": "InstanceId", "OutputValue": seat["Instance"]}
                    ]
                },
                {"Enrollment": "closed"},
                {},
            )

        with patch.object(pilot, "check_generation", side_effect=generation):

            def verify(seats):
                pilot.verify_controller(seats, "c1", self.instance)

            for bad in ([], [a, a], [b], [a, b]):
                with self.assertRaises(ValueError):
                    verify(bad)
            self.params["InstanceArns"] = both
            with self.assertRaisesRegex(ValueError, "IAM"):
                verify([a, b])
            self.iam.get_role_policy.return_value["PolicyDocument"] = pilot.wake_policy(
                both
            )
            verify([a, b])
            with self.assertRaises(ValueError):
                verify([b, a])
            self.params["InstanceArns"] = single
            with self.assertRaisesRegex(ValueError, "IAM"):
                verify([a])
            self.iam.get_role_policy.return_value["PolicyDocument"] = pilot.wake_policy(
                single
            )
            verify([a])
            with self.assertRaises(ValueError):
                verify([a, b])
        self.cf.update_stack.assert_not_called()

    def test_verify_only_rejects_open_grants_or_untrusted_role(self):
        with self.assertRaisesRegex(ValueError, "temporary"):
            pilot.verify_controller([self.seat], "c1", self.instance)
        self.params.update(Bootstrap="closed", OperatorDiagnostics="disabled")
        trust = self.iam.get_role.return_value["Role"]["AssumeRolePolicyDocument"]
        with (
            patch.dict(trust["Statement"][0], Principal="*"),
            self.assertRaisesRegex(ValueError, "trust"),
        ):
            pilot.verify_controller([self.seat], "c1", self.instance)
        self.cf.update_stack.assert_not_called()

    def test_guest_protections(self):
        seat = dict(self.seat, Instance=self.guest)
        guest = self.stack(pilot.PROJECT + "-test1-g1")
        guest["Outputs"].extend(
            [
                {"OutputKey": "DataVolumeId", "OutputValue": "data"},
                {"OutputKey": "GuestRoleArn", "OutputValue": "role"},
            ]
        )
        opts = {
            "HttpTokens": "required",
            "HttpPutResponseHopLimit": 1,
            "InstanceMetadataTags": "disabled",
            "State": "applied",
        }
        self.managed.update(
            MetadataOptions=opts,
            HibernationOptions={"Configured": True},
            RootDeviceName="/dev/xvda",
            BlockDeviceMappings=[
                {
                    "DeviceName": dev,
                    "Ebs": {"VolumeId": vol, "DeleteOnTermination": vol == "root"},
                }
                for dev, vol in (("/dev/xvda", "root"), ("/dev/sdf", "data"))
            ],
        )
        protection = {"Value": True}
        self.ec2.describe_instance_attribute.return_value = {
            "DisableApiTermination": protection
        }
        data = {
            "Encrypted": True,
            "VolumeId": "data",
            "Size": 172,
            "Attachments": [{"InstanceId": self.guest, "State": "attached"}],
        }
        self.ec2.describe_volumes.return_value = {
            "Volumes": [data, dict(data, VolumeId="root", Size=128)]
        }
        policy = {"StackPolicyBody": (pilot.AWS / "immutable.json").read_text()}
        self.cf.get_stack_policy.return_value = policy
        with (
            patch.object(pilot, "stack", return_value=guest),
            patch.object(pilot, "verify_profile"),
            patch.object(pilot, "verify_role") as role,
        ):
            pilot.verify_guest(seat)
            name, stmt = role.call_args.args[1], role.call_args.args[2]["Statement"][0]
            self.assertEqual(name, "SelfStop")
            self.assertEqual(stmt["Resource"], self.params["InstanceArns"])
            self.assertEqual(
                stmt["Condition"]["ArnEquals"],
                {"ec2:SourceInstanceARN": self.params["InstanceArns"]},
            )
            for record, change in [
                (policy, {"StackPolicyBody": "{}"}),
                (opts, {"HttpTokens": "optional"}),
                (opts, {"HttpPutResponseHopLimit": 2}),
                (opts, {"InstanceMetadataTags": "enabled"}),
                (protection, {"Value": False}),
                (data, {"Encrypted": False}),
                (
                    self.managed["BlockDeviceMappings"][1]["Ebs"],
                    {"DeleteOnTermination": True},
                ),
                (guest, {"StackStatus": "UPDATE_ROLLBACK_COMPLETE"}),
            ]:
                with (
                    self.subTest(change=change),
                    patch.dict(record, change),
                    self.assertRaises(ValueError),
                ):
                    pilot.verify_guest(seat)
            guest["Outputs"] = [o for o in guest["Outputs"] if o["OutputKey"] != "DataVolumeId"]
            guest["Parameters"].append({"ParameterKey": "RootThroughput", "ParameterValue": "125"})
            (mapping, _) = self.managed["BlockDeviceMappings"]
            self.managed["BlockDeviceMappings"] = [mapping]
            mapping["Ebs"]["DeleteOnTermination"] = False
            data["Attachments"][0]["DeleteOnTermination"] = False
            disk = dict(data, VolumeId="root", Size=500, VolumeType="gp3", Iops=3000, Throughput=125)
            self.ec2.describe_volumes.return_value = {"Volumes": [disk]}
            pilot.verify_guest(seat)
            for record, change in [(mapping["Ebs"], {"DeleteOnTermination": True}),
                                   (disk, {"Encrypted": False}), (disk, {"Size": 128}),
                                   (disk, {"Throughput": 500}), (disk, {"Iops": 6000})]:
                with patch.dict(record, change), self.assertRaises(ValueError):
                    pilot.verify_guest(seat)
        self.cf.update_stack.assert_not_called()

    def test_reject_role_drift(self):
        document = self.iam.get_role_policy.return_value["PolicyDocument"]
        start = next(
            s for s in document["Statement"] if s["Action"] == "ec2:StartInstances"
        )
        for changes in [
            {"Resource": "*"},
            {"Resource": [self.params["InstanceArns"], "*"]},
            {"Effect": "Deny"},
            {"Condition": {}},
            {"Action": ["ec2:StartInstances", "ec2:StopInstances"]},
        ]:
            with (
                self.subTest(changes=changes),
                patch.dict(start, changes),
                self.assertRaisesRegex(ValueError, "IAM"),
            ):
                self.finish()
        self.ssm.describe_instance_information.assert_not_called()

    def test_retry_verification_only(self):
        with (
            patch.dict(
                self.iam.list_role_policies.return_value,
                PolicyNames=["WakeApprovedWorkstations", "NonInteractiveDiagnostics"],
            ),
            self.assertRaisesRegex(ValueError, "IAM"),
        ):
            self.finish()
        with (
            patch.dict(
                self.iam.get_role_policy.return_value["PolicyDocument"],
                Statement=[{"Action": "ssm:*"}],
            ),
            self.assertRaisesRegex(ValueError, "IAM"),
        ):
            self.finish()
        with (
            patch.dict(
                self.ssm.describe_instance_information.return_value,
                InstanceInformationList=[
                    {"InstanceId": self.instance, "PingStatus": "Online"}
                ],
            ),
            self.assertRaisesRegex(ValueError, "SSM"),
        ):
            self.finish()
        self.finish()
        self.cf.update_stack.assert_called_once()


if __name__ == "__main__":
    unittest.main()
