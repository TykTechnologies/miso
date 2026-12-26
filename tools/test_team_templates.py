"""Offline checks for the 20 team templates and their independent IAM limits."""

import json
import re
import runpy
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import team_infra
import team_templates as team

AMI = "ami-0123456789abcdef0"
BOUNDARY = "arn:aws:iam::123456789012:policy/miso-workstations/team/miso02-g1"
SECRET = "arn:aws:secretsmanager:us-east-2:123456789012:secret:miso-workstations/miso02/g1/bootstrap-aB9zZ1"


class TeamTemplates(unittest.TestCase):
    def test_optional_telemetry_and_ssm_permission_agree(self):
        for enabled in (False, True):
            with patch.object(team_infra, "BRONTO_EU", enabled):
                rendered = json.dumps(team_infra.controller("sample-bucket"))
                self.assertEqual("ssm:GetParameter" in rendered, enabled)
                self.assertEqual("BRONTO_EU=1 bash ./install.sh" in rendered, enabled)
                self.assertIn("team-exchange.service", rendered)

    def test_template_digest_detects_changes_in_either_state(self):
        before = team.fleet_digest()
        for changed in (False, True):
            original = team.render

            def render(*args, closed=False, original=original, changed=changed):
                body = original(*args, closed=closed)
                if closed == changed:
                    body["Description"] = "different"
                return body

            with patch.object(team, "render", render):
                self.assertNotEqual(team.fleet_digest(), before)

    @patch.object(team, "PRECREATE_PROFILES", False)
    def test_all_team_slots(self):
        self.assertEqual(len(team.SLOTS), 20)
        for n in range(2, 22):
            slot = f"miso{n:02d}"
            with self.subTest(slot=slot):
                arn = BOUNDARY.replace("miso02", slot)
                self.assertEqual(team.guest_boundary_arn(slot), arn)
                doc = team.render(slot, AMI, arn)
                self.assertEqual(json.loads(json.dumps(doc)), doc)
                closed = team.render(slot, AMI, arn, closed=True)
                self.assertEqual(closed["Parameters"]["Enrollment"]["AllowedValues"], ["closed"])
                closed["Parameters"]["Enrollment"]["AllowedValues"] = ["open", "closed"]
                self.assertEqual(doc, closed)
                params = doc["Parameters"]
                fixed = {
                    "PerimeterStack": "miso-workstations-perimeter-miso",
                    "Slot": slot,
                    "HostOctet": str(132 + n),
                    "Generation": "g1",
                    "ImageId": AMI,
                    "Size": "standard",
                    "RootThroughput": 125,
                }
                self.assertEqual(
                    params.keys(), fixed.keys() | {"Owner", "EnrollmentSecretArn", "Enrollment"}
                )
                for name, value in fixed.items():
                    self.assertEqual(params[name]["AllowedValues"], [value])
                self.assertEqual(params["Enrollment"]["AllowedValues"], ["open", "closed"])
                self.assertEqual(params["Enrollment"]["Default"], "closed")
                for key in ("Data", "DataAttachment"):
                    self.assertNotIn(key, doc["Resources"])
                self.assertNotIn("DataVolumeId", doc["Outputs"])
                (mapping,) = doc["Resources"]["Node"]["Properties"]["BlockDeviceMappings"]
                root = mapping["Ebs"]
                self.assertEqual(root["VolumeSize"], 500)
                self.assertTrue(root["Encrypted"])
                self.assertFalse(root["DeleteOnTermination"])
                self.assertEqual(
                    doc["Resources"]["GuestRole"]["Properties"]["PermissionsBoundary"], arn
                )
                secret = SECRET.replace("miso02", slot)
                self.assertTrue(
                    re.fullmatch(params["EnrollmentSecretArn"]["AllowedPattern"], secret)
                )
                policy = team.guest_boundary(slot)
                self.assertEqual(json.loads(json.dumps(policy)), policy)
                read = policy["Statement"][1]
                self.assertEqual(
                    read["Resource"].replace("${aws:PrincipalTag/MisoBootstrapSuffix}", "aB9zZ1"),
                    secret,
                )

    def test_reject_unapproved_inputs(self):
        for slot in (None, "miso01", "miso2", "miso22", "miso02/g1", "miso02\n"):
            with self.assertRaises(ValueError):
                team.render(slot, AMI, BOUNDARY)
            with self.assertRaises(ValueError):
                team.guest_boundary(slot)
        for image in (None, "", "ami-*", AMI.upper(), AMI + "1"):
            with self.assertRaises(ValueError):
                team.render("miso02", image, BOUNDARY)
        for boundary in (None, "", BOUNDARY.replace("miso02", "miso03"), BOUNDARY + "*"):
            with self.assertRaises(ValueError):
                team.render("miso02", AMI, boundary)

    def test_owner_and_secret_patterns(self):
        params = team.render("miso02", AMI, BOUNDARY)["Parameters"]
        owner = params["Owner"]["AllowedPattern"]
        self.assertTrue(re.fullmatch(owner, "0a" * 16))
        for other in ("", "a" * 31, "a" * 33, "F" * 32, "g" * 32):
            self.assertFalse(re.fullmatch(owner, other))
        pattern = params["EnrollmentSecretArn"]["AllowedPattern"]
        for other in (
            SECRET.replace("miso02", "miso03"),
            SECRET.replace("g1", "g2"),
            SECRET.replace("123456789012", "111111111111"),
            SECRET.replace("us-east-2", "us-east-1"),
            SECRET[:-1],
            SECRET + "1",
            SECRET[:-1] + "*",
        ):
            self.assertFalse(re.fullmatch(pattern, other))

    @patch.object(team, "PRECREATE_PROFILES", False)
    def test_intrinsics_and_grant_closure(self):
        doc = team.render("miso02", AMI, BOUNDARY)
        self.assertEqual(
            doc["Rules"]["TeamDeployment"]["Assertions"],
            [
                {"Assert": {"Fn::Equals": [{"Ref": "AWS::Region"}, "us-east-2"]}},
                {"Assert": {"Fn::Equals": [{"Ref": "AWS::AccountId"}, "123456789012"]}},
            ],
        )
        self.assertEqual(
            doc["Outputs"]["GuestRoleArn"]["Value"], {"Fn::GetAtt": ["GuestRole", "Arn"]}
        )
        resources = doc["Resources"]
        node = resources["Node"]["Properties"]
        self.assertEqual(node["ImageId"], {"Ref": "ImageId"})
        self.assertEqual(
            node["InstanceType"], {"Fn::FindInMap": ["Profiles", {"Ref": "Size"}, "Type"]}
        )
        ip = node["NetworkInterfaces"][0]["PrivateIpAddress"]
        prefix = {"Fn::ImportValue": {"Fn::Sub": "${PerimeterStack}-Prefix"}}
        self.assertEqual(ip, {"Fn::Join": [".", [prefix, {"Ref": "HostOctet"}]]})
        header, _ = node["UserData"]["Fn::Base64"]["Fn::Join"][1]
        self.assertEqual(header["Fn::Sub"][1], {"Prefix": prefix})
        self.assertEqual(
            node["NetworkInterfaces"][0]["GroupSet"],
            [{"Fn::ImportValue": "miso-workstations-team-network-SecurityGroup"}],
        )
        self.assertEqual(
            resources["GuestRole"]["Properties"]["Path"], "/miso-workstations/team/miso02-g1/"
        )
        self.assertEqual(
            resources["Profile"]["Properties"]["Path"], "/miso-workstations/team/miso02-g1/"
        )
        self.assertEqual(
            doc["Conditions"], {"Enrolling": {"Fn::Equals": [{"Ref": "Enrollment"}, "open"]}}
        )
        grant = resources["EnrollmentGrant"]
        self.assertEqual(grant["Condition"], "Enrolling")
        self.assertEqual(
            grant["Properties"]["PolicyDocument"]["Statement"][0]["Resource"],
            {"Ref": "EnrollmentSecretArn"},
        )
        tags = {tag["Key"]: tag["Value"] for tag in resources["GuestRole"]["Properties"]["Tags"]}
        self.assertEqual(tags["MisoOwner"], {"Ref": "Owner"})
        self.assertEqual(
            tags["MisoBootstrapSuffix"],
            {"Fn::Select": [1, {"Fn::Split": ["/bootstrap-", {"Ref": "EnrollmentSecretArn"}]}]},
        )

    def test_only_self_stop_and_this_secret(self):
        policy = team.guest_boundary("miso02")
        self.assertEqual(policy["Version"], "2012-10-17")
        stop, read = policy["Statement"]
        self.assertEqual(stop["Action"], "ec2:StopInstances")
        instance = "arn:aws:ec2:us-east-2:123456789012:instance/"
        self.assertEqual(stop["Resource"], instance + "*")
        self.assertEqual(
            stop["Condition"]["ArnEquals"],
            {"ec2:SourceInstanceARN": instance + "${ec2:InstanceID}"},
        )
        self.assertEqual(
            stop["Condition"]["StringEquals"]["aws:ResourceTag/MisoWorkstation"], "managed"
        )
        self.assertEqual(read["Action"], "secretsmanager:GetSecretValue")
        self.assertNotIn("*", read["Resource"])
        self.assertEqual(
            read["Condition"]["StringEquals"]["aws:ResourceTag/Project"], "miso-workstations"
        )
        for statement in (stop, read):
            self.assertEqual(statement["Effect"], "Allow")
            tags = statement["Condition"]["StringEquals"]
            self.assertEqual(tags["aws:ResourceTag/MisoOwner"], "${aws:PrincipalTag/MisoOwner}")
            for kind in ("ResourceTag", "PrincipalTag"):
                self.assertEqual(tags[f"aws:{kind}/MisoSlot"], "miso02")
                self.assertEqual(tags[f"aws:{kind}/MisoGeneration"], "g1")

    def test_embedded_team_boot(self):
        props = team.render("miso02", AMI, BOUNDARY)["Resources"]["Node"]["Properties"]
        header, team_boot = props["UserData"]["Fn::Base64"]["Fn::Join"][1]
        script = header["Fn::Sub"][0]
        values = {
            "Slot": "miso02",
            "Generation": "g1",
            "Owner": "f" * 32,
            "Prefix": "10.90.41",
            "HostOctet": "134",
            "AWS::AccountId": "123456789012",
            "AWS::Region": "us-east-2",
            "EnrollmentSecretArn": SECRET,
        }
        user_data = re.sub(r"\$\{([^}]+)\}", lambda m: values[m[1]], script) + team_boot
        self.assertLessEqual(len(user_data.encode()), 16384)
        self.assertIn("MISO_CONTROLLER_IP='10.90.41.37'", user_data)
        self.assertIn("MISO_PROXY_URL='http://10.90.41.52:3128'", user_data)
        boot = team_boot.split("<<'MISO_TEAM_BOOT'\n")[1].split("MISO_TEAM_BOOT\n")[0]
        for body in (user_data, boot):
            subprocess.run(["bash", "-n"], input=body, text=True, check=True)
        self.assertIn("MISO_CONTROLLER_IP == 10.90.41.37", boot)
        self.assertIn("/usr/bin/python3 /run/miso-team/enroll.py", boot)
        enroll = team_boot.split("<<'MISO_TEAM_ENROLL'\n")[1].split("MISO_TEAM_ENROLL\n")[0]
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "enroll.py"
            path.write_text(enroll)
            ns = runpy.run_path(str(path))
        env = {
            "MISO_SLOT": "miso02",
            "MISO_GENERATION": "g1",
            "MISO_REGION": "us-east-2",
            "MISO_PRIVATE_IP": "10.90.41.134",
            "MISO_CONTROLLER_IP": "10.90.41.37",
            "MISO_ENROLLMENT_ARN": SECRET,
        }
        meta = {
            "accountId": "123456789012",
            "region": "us-east-2",
            "instanceId": "i-" + "0" * 17,
            "privateIp": env["MISO_PRIVATE_IP"],
        }
        self.assertEqual(ns["verify_assignment"](env, meta)["controller_ip"], "10.90.41.37")
        for other in ("10.90.41.36", "10.90.40.37", "10.90.41.52"):
            with self.assertRaises(ValueError):
                ns["verify_assignment"](dict(env, MISO_CONTROLLER_IP=other), meta)


class TeamPolicies(unittest.TestCase):
    def setUp(self):
        self.subnet = "subnet-" + "1" * 17
        self.sg = "sg-" + "2" * 17
        self.url = (
            "https://"
            + "b" * 63
            + ".s3.us-east-2.amazonaws.com/team/templates/"
            + "1" * 64
            + ".json"
        )
        self.close = self.url.replace("1" * 64, "2" * 64)
        self.role = "arn:aws:iam::123456789012:role/miso-team-miso02-exec"

    @staticmethod
    def grants(policy, action):
        return [
            s
            for s in policy["Statement"]
            if s["Action"] == action or isinstance(s["Action"], list) and action in s["Action"]
        ]

    @patch.object(team, "PRECREATE_PROFILES", False)
    def test_isolated_execution_roles(self):
        for slot in team.SLOTS:
            policy = team.exec_policy(slot, AMI, self.subnet, self.sg)
            self.assertLessEqual(len(json.dumps(policy, separators=(",", ":"))), 6144)
            role = f"arn:aws:iam::123456789012:role/miso-workstations/team/{slot}-g1/*"
            (create,) = self.grants(policy, "iam:CreateRole")
            self.assertEqual(create["Resource"], role)
            self.assertEqual(
                create["Condition"]["ArnEquals"]["iam:PermissionsBoundary"],
                team.guest_boundary_arn(slot),
            )
            for action in ("iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:PassRole"):
                (grant,) = self.grants(policy, action)
                self.assertEqual(grant["Resource"], role)
            self.assertEqual(
                grant["Condition"]["StringEquals"]["iam:PassedToService"], "ec2.amazonaws.com"
            )
            for action in (
                "iam:PutRolePermissionsBoundary",
                "iam:DeleteRolePermissionsBoundary",
                "iam:AttachRolePolicy",
                "iam:UpdateAssumeRolePolicy",
                "ec2:TerminateInstances",
                "ec2:DetachVolume",
                "ec2:DeleteVolume",
                "ec2:StartInstances",
                "secretsmanager:GetSecretValue",
            ):
                self.assertFalse(self.grants(policy, action))
            ids, interface, instance, root = self.grants(policy, "ec2:RunInstances")
            self.assertEqual(
                ids["Resource"],
                [
                    "arn:aws:ec2:us-east-2::image/" + AMI,
                    "arn:aws:ec2:us-east-2:123456789012:subnet/" + self.subnet,
                    "arn:aws:ec2:us-east-2:123456789012:security-group/" + self.sg,
                ],
            )
            self.assertEqual(interface["Condition"]["ArnEquals"]["ec2:Subnet"], ids["Resource"][1])
            self.assertEqual(instance["Condition"]["StringEquals"]["aws:RequestTag/MisoSlot"], slot)
            self.assertEqual(
                instance["Condition"]["StringEquals"]["ec2:InstanceType"], "m6a.2xlarge"
            )
            self.assertEqual(root["Condition"]["NumericEquals"]["ec2:VolumeSize"], 500)
            self.assertEqual(root["Condition"]["Bool"]["ec2:Encrypted"], "true")
            self.assertEqual(root["Condition"]["StringEquals"]["ec2:VolumeType"], "gp3")
            for action in ("ec2:CreateVolume", "ec2:AttachVolume"):
                self.assertFalse(self.grants(policy, action))
            (create_tags,) = self.grants(policy, "ec2:CreateTags")
            self.assertEqual(
                create_tags["Condition"]["StringEquals"]["ec2:CreateAction"], "RunInstances"
            )

    @patch.object(team, "PRECREATE_PROFILES", True)
    def test_precreated_profiles_match_open_and_closed_templates(self):
        urls = {s: {"create": self.url, "close": self.close} for s in team.SLOTS}
        doc = team_infra.permissions("test-bucket", self.subnet, self.sg, AMI, urls)
        resources = doc["Resources"]
        self.assertLessEqual(len(resources), 500)
        self.assertLessEqual(len(json.dumps(doc).encode()), 1024 * 1024)
        for slot in team.SLOTS:
            with self.subTest(slot=slot):
                role = resources["Guest" + slot]["Properties"]
                profile = resources["Profile" + slot]["Properties"]
                name = role["RoleName"]
                path = f"/miso-workstations/team/{slot}-g1/"
                self.assertNotIn("Policies", role)
                self.assertNotIn("ManagedPolicyArns", role)
                self.assertEqual(role["PermissionsBoundary"], {"Ref": "Boundary" + slot})
                self.assertEqual(role["Path"], path)
                self.assertEqual(
                    profile,
                    {"InstanceProfileName": name, "Path": path, "Roles": [{"Ref": "Guest" + slot}]},
                )
                self.assertEqual(
                    {x["Key"]: x["Value"] for x in role["Tags"]},
                    {"MisoSlot": slot, "MisoGeneration": "g1"},
                )
                boundary = team.guest_boundary_arn(slot)
                opened = team.render(slot, AMI, boundary)
                closed = team.render(slot, AMI, boundary, closed=True)
                self.assertEqual(closed["Parameters"]["Enrollment"]["AllowedValues"], ["closed"])
                closed["Parameters"]["Enrollment"]["AllowedValues"] = ["open", "closed"]
                self.assertEqual(opened, closed)
                guest = opened["Resources"]
                self.assertNotIn("GuestRole", guest)
                self.assertNotIn("Profile", guest)
                self.assertEqual(guest["Node"]["Properties"]["IamInstanceProfile"], name)
                self.assertEqual(guest["EnrollmentGrant"]["Condition"], "Enrolling")
                for key in ("SelfStop", "EnrollmentGrant"):
                    self.assertEqual(guest[key]["Properties"]["Roles"], [name])
                arn = team.IAM + "role" + path + name
                self.assertEqual(opened["Outputs"]["GuestRoleArn"]["Value"], arn)
                submit = resources["Submit" + slot]["Properties"]["Policies"][0]["PolicyDocument"]
                execute = resources["Execute" + slot]["Properties"]["Policies"][0]["PolicyDocument"]
                for policy in (submit, execute):
                    self.assertLessEqual(len(json.dumps(policy)), 10240)
                    for action in (
                        "iam:CreateRole",
                        "iam:DeleteRole",
                        "iam:CreateInstanceProfile",
                        "iam:AddRoleToInstanceProfile",
                        "iam:RemoveRoleFromInstanceProfile",
                        "iam:DeleteInstanceProfile",
                        "iam:UntagRole",
                        "iam:UpdateAssumeRolePolicy",
                        "iam:PutRolePermissionsBoundary",
                        "iam:DeleteRolePermissionsBoundary",
                    ):
                        self.assertFalse(self.grants(policy, action))
                    (read,) = self.grants(policy, "iam:GetInstanceProfile")
                    self.assertEqual(read["Resource"], team.IAM + "instance-profile" + path + name)
                self.assertFalse(self.grants(execute, "iam:TagRole"))
                self.assertFalse(self.grants(submit, "iam:PutRolePolicy"))
                for action in ("iam:PutRolePolicy", "iam:DeleteRolePolicy", "iam:PassRole"):
                    (grant,) = self.grants(execute, action)
                    self.assertEqual(grant["Resource"], arn)
                (bind,) = self.grants(submit, "iam:TagRole")
                self.assertEqual(bind["Resource"], arn)
                cond = bind["Condition"]
                self.assertEqual(
                    cond["StringEquals"],
                    {"iam:ResourceTag/MisoSlot": slot, "iam:ResourceTag/MisoGeneration": "g1"},
                )
                names = {"MisoOwner": 32, "MisoBootstrapSuffix": 6}
                self.assertEqual(cond["Null"], {"iam:ResourceTag/" + k: "true" for k in names})
                self.assertEqual(
                    cond["StringLike"], {"aws:RequestTag/" + k: "?" * n for k, n in names.items()}
                )
                self.assertEqual(cond["ForAllValues:StringEquals"]["aws:TagKeys"], list(names))

    def test_submitter_can_only_update_to_closed_template(self):
        self.assertEqual(team.exec_role_arn("miso02"), self.role)
        self.assertEqual(team.worker_role_arn("miso02"), self.role.replace("-exec", "-submit"))
        for slot in team.SLOTS:
            role = team.exec_role_arn(slot)
            policy = team.worker_guest_policy(slot, self.url, role, close_url=self.close)
            self.assertLessEqual(len(json.dumps(policy, separators=(",", ":"))), 6144)
            for action, url in (("CreateStack", self.url), ("UpdateStack", self.close)):
                (grant,) = self.grants(policy, "cloudformation:" + action)
                self.assertEqual(
                    grant["Resource"],
                    f"arn:aws:cloudformation:us-east-2:123456789012:stack/miso-workstations-{slot}-g1/*",
                )
                self.assertEqual(
                    grant["Condition"]["StringEquals"]["cloudformation:TemplateUrl"], url
                )
                self.assertEqual(grant["Condition"]["StringEquals"]["cloudformation:RoleArn"], role)
            (grant,) = self.grants(policy, "iam:PassRole")
            self.assertEqual(grant["Resource"], role)
            self.assertEqual(
                grant["Condition"]["StringEquals"]["iam:PassedToService"],
                "cloudformation.amazonaws.com",
            )
            (grant,) = self.grants(policy, "secretsmanager:CreateSecret")
            self.assertEqual(grant["Resource"], SECRET[:-6].replace("miso02", slot) + "??????")
            self.assertEqual(grant["Condition"]["StringEquals"]["aws:RequestTag/MisoSlot"], slot)
            for action in (
                "cloudformation:CreateChangeSet",
                "cloudformation:SetStackPolicy",
                "secretsmanager:GetSecretValue",
                "secretsmanager:PutSecretValue",
                "s3:PutObject",
                "iam:CreateRole",
            ):
                self.assertFalse(self.grants(policy, action))

    def test_reject_policy_scope_changes(self):
        for image, subnet, sg in (
            ("ami-*", self.subnet, self.sg),
            (AMI, "subnet-*", self.sg),
            (AMI, self.subnet, "sg-*"),
        ):
            with self.assertRaises(ValueError):
                team.exec_policy("miso02", image, subnet, sg)
        for url, role, close in (
            (self.url, self.role, None),
            (self.url, self.role, self.url),
            (self.url, self.role.replace("miso02", "miso03"), self.close),
            (self.url.replace("https://", "http://"), self.role, self.close),
            (self.url, self.role, self.close.replace("b" * 63, "other")),
            (self.url, self.role, self.close.replace("2" * 64, "*")),
        ):
            with self.assertRaises(ValueError):
                team.worker_guest_policy("miso02", url, role, close_url=close)

class DeploymentPlanTest(unittest.TestCase):
    """Build a complete local plan without reaching cloud or production state."""

    def test_offline_team_rollout(self):
        import base64
        import io
        import tarfile

        import deploy_team as deploy
        import enroll
        import pilot
        import selfservice

        def archive(path, files):
            with tarfile.open(path, "w:gz") as stream:
                for name, raw in files.items():
                    item = tarfile.TarInfo(name)
                    item.size = len(raw)
                    stream.addfile(item, io.BytesIO(raw))
            return deploy.digest(path.read_bytes())

        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(selfservice.team())
        self.enterContext(patch.object(pilot, "connect", side_effect=AssertionError("offline")))
        cfg = root / "config"
        cfg.mkdir(mode=0o700)
        enroll.prepare_controller(cfg)
        pins = deploy.digest((cfg / "controller-pins.json").read_bytes())
        controller_files = {
            name: (deploy.ROOT / "packaging/controller" / name).read_bytes()
            for name in (
                "team-exchange.py", "team-exchange.service", "install.sh", "hibernation.yaml"
            )
        }
        controller_files["miso-controller"] = b"offline test"
        dependencies = {
            f"vendor/{name}/__init__.py": b""
            for name in ("boto3", "botocore", "yaml", "cryptography")
        }
        spec = {
            "tailnet": "example-tailnet",
            "bucket": f"{pilot.PROJECT}-team-network-exchange-example",
            "vpc": "vpc-" + "1" * 17,
            "subnet": "subnet-" + "2" * 17,
            "guest_group": "sg-" + "3" * 17,
            "relay_group": "sg-" + "4" * 17,
            "worker_group": "sg-" + "5" * 17,
            "base_image": "ami-" + "6" * 17,
            "guest_image": AMI,
            "controller_sha256": archive(root / "controller.tgz", controller_files),
            "vendor_sha256": archive(root / "vendor.tgz", dependencies),
            "worker_exchange_monthly_usd": 65,
        }
        deploy.pin(root / "inventory.json", deploy.compact(spec))
        self.assertEqual(spec, deploy.inventory(root))
        _, docs, _, _, _ = deploy.plan(root, spec, None, pins)
        props = docs["controller"]["Resources"]["Controller"]["Properties"]
        script = props["UserData"]["Fn::Base64"]["Fn::Sub"][0]
        self.assertIn("team-exchange.py", script)
        self.assertIn("TEAM_BUCKET=", script)
        self.assertIn(enroll.controller_ip(), script)
        self.assertNotIn("pilot-exchange.py", script)
        self.assertEqual(props["NetworkInterfaces"][0]["PrivateIpAddress"], enroll.controller_ip())
        self.assertEqual(len(deploy.load(cfg / "templates.json")), len(team.SLOTS))
        instance = "i-" + "7" * 17
        sha, docs, _, _, _ = deploy.plan(root, spec, instance, pins)
        self.assertEqual(sha, deploy.digest((root / "worker-plan.json").read_bytes()))
        worker = docs["worker"]["Resources"]["Worker"]["Properties"]
        script = base64.b64decode(worker["UserData"]).decode()
        self.assertIn("bash install-worker.sh", script)
        self.assertNotIn("ENROLLMENT_ARN", script)
        self.assertNotIn("${", script)
        with tarfile.open(root / "worker.tgz") as stream:
            self.assertIn("tools/team_worker.py", stream.getnames())
            self.assertNotIn("config/relay.json", stream.getnames())
            self.assertEqual(
                {n for n in stream.getnames() if n.startswith("config/")},
                {"config/" + n for n in deploy.CONFIG},
            )
        with self.assertRaisesRegex(ValueError, "digest mismatch"):
            deploy.plan(root, spec, instance, "0" * 64)


@patch.object(team, "PRECREATE_PROFILES", True)
class ProfileBinding(unittest.TestCase):
    owner = "f" * 32
    slot = "miso02"

    def setUp(self):
        iam = self.iam = Mock()
        self.tags = [
            {"Key": "MisoSlot", "Value": self.slot},
            {"Key": "MisoGeneration", "Value": "g1"},
        ]
        self.role = {
            "Arn": team._prepared_arn(self.slot, "role"),
            "Tags": self.tags,
            "PermissionsBoundary": {"PermissionsBoundaryArn": BOUNDARY},
            "AssumeRolePolicyDocument": team.guest_trust(),
        }
        self.profile = {
            "Arn": team._prepared_arn(self.slot, "instance-profile"),
            "Roles": [self.role],
        }
        iam.get_instance_profile.return_value = {"InstanceProfile": self.profile}
        iam.get_role.return_value = {"Role": self.role}
        iam.list_role_policies.return_value = {"IsTruncated": False, "PolicyNames": []}
        iam.list_attached_role_policies.return_value = {
            "IsTruncated": False,
            "AttachedPolicies": [],
        }
        iam.tag_role.side_effect = lambda **kw: self.tags.extend(kw["Tags"])

    def bind(self):
        team.bind_profile(self.iam, self.slot, self.owner, SECRET)

    def test_binding_is_single_use(self):
        self.bind()
        with self.assertRaisesRegex(ValueError, "already exists"):
            self.bind()
        self.iam.tag_role.assert_called_once_with(
            RoleName=team.profile_name(self.slot),
            Tags=[
                {"Key": "MisoOwner", "Value": self.owner},
                {"Key": "MisoBootstrapSuffix", "Value": SECRET[-6:]},
            ],
        )

    def test_reject_cross_slot_or_invalid_binding(self):
        for owner, arn in (
            (self.owner, SECRET.replace("miso02", "miso03")),
            (self.owner, SECRET + "*"),
            ("x" * 32, SECRET),
        ):
            with self.assertRaises(ValueError):
                team.bind_profile(self.iam, self.slot, owner, arn)
        with patch.object(team, "PRECREATE_PROFILES", False), self.assertRaises(ValueError):
            self.bind()
        self.assertFalse(self.iam.mock_calls)

    def test_fail_closed_before_tagging(self):
        for obj, key, value in (
            (self.role, "AssumeRolePolicyDocument", {}),
            (self.role, "PermissionsBoundary", {"PermissionsBoundaryArn": "wrong"}),
            (self.role, "Tags", self.tags + [{"Key": "MisoOwner", "Value": self.owner}]),
            (self.profile, "Arn", team._prepared_arn("miso03", "instance-profile")),
            (self.profile, "Roles", []),
            (self.iam.list_role_policies.return_value, "PolicyNames", ["SelfStop"]),
            (self.iam.list_attached_role_policies.return_value, "IsTruncated", True),
        ):
            with patch.dict(obj, {key: value}), self.assertRaises(ValueError):
                self.bind()
        self.iam.tag_role.assert_not_called()

    @patch.object(team.time, "sleep")
    def test_verify_after_tagging(self, sleep):
        self.iam.tag_role.side_effect = None
        with self.assertRaises(TimeoutError):
            self.bind()
        self.iam.tag_role.assert_called_once()
        self.assertEqual(sleep.call_count, 9)
        self.iam.tag_role.side_effect = lambda **kw: self.tags.extend(kw["Tags"][:1])
        with self.assertRaisesRegex(ValueError, "mismatch"):
            self.bind()


if __name__ == "__main__":
    unittest.main()
