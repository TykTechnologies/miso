"""Offline security checks for relationships the CloudFormation linter cannot verify."""

import json
import re
import subprocess
import unittest
from pathlib import Path

import yaml


class Loader(yaml.SafeLoader):
    pass


def intrinsic(loader, name, node):
    return {
        name: {
            "scalar": loader.construct_scalar,
            "sequence": loader.construct_sequence,
            "mapping": loader.construct_mapping,
        }[node.id](node)
    }


Loader.add_multi_constructor("!", intrinsic)
ROOT = Path(__file__).resolve().parent
STACKS = {p.stem: yaml.load(p.read_text(), Loader) for p in ROOT.glob("*.yaml")}


def props(stack, resource):
    return STACKS[stack]["Resources"][resource]["Properties"]


def ref(name):
    return {"Ref": name}


def tags(resource):
    return {t["Key"]: t["Value"] for t in resource["Tags"]}


class Boundaries(unittest.TestCase):
    def test_guard_origins_can_resolve(self):
        domains = props("perimeter", "DNSAllow")["Domains"]
        suffixes = tuple(name[1:] for name in domains if name.startswith("*."))
        for line in (ROOT / "guard/services.txt").read_text().splitlines():
            host = line.partition("#")[0].strip()
            if host:
                self.assertTrue(host in domains or host.endswith(suffixes), host)

    def test_instances(self):
        for name, stack in STACKS.items():
            for key, resource in stack["Resources"].items():
                p = resource.get("Properties", {})
                if resource["Type"] == "AWS::EC2::Subnet":
                    self.assertIs(p["MapPublicIpOnLaunch"], False)
                if resource["Type"] == "AWS::EC2::Volume":
                    self.assertIs(p["Encrypted"], True)
                if resource["Type"] != "AWS::EC2::Instance":
                    continue
                with self.subTest(stack=name, resource=key):
                    self.assertNotIn("KeyName", p)
                    self.assertEqual(p["MetadataOptions"]["HttpTokens"], "required")
                    self.assertEqual(p["MetadataOptions"]["HttpPutResponseHopLimit"], 1)
                    (iface,) = p["NetworkInterfaces"]
                    self.assertIs(iface["AssociatePublicIpAddress"], False)
                    (root,) = p["BlockDeviceMappings"]
                    self.assertIs(root["Ebs"]["Encrypted"], True)
                    script = p["UserData"]["Fn::Base64"]["Sub"]
                    if isinstance(script, list):
                        script = script[0]
                    self.assertNotRegex(script, r"BEGIN .*PRIVATE KEY|tskey-|secretsmanager:.*SecretString|set -x")
                    rendered = re.sub(r"\$\{[\w:]+\}", "placeholder", script)
                    subprocess.run(["bash", "-n"], input=rendered, text=True, check=True)

    def test_private_network(self):
        perimeter = STACKS["perimeter"]["Resources"]
        self.assertEqual(
            props("perimeter", "HumanAssociation"),
            {"RouteTableId": ref("HumanRoutes"), "SubnetId": ref("HumanSubnet")},
        )
        for resource in perimeter.values():
            if resource["Type"] in ("AWS::EC2::Route", "AWS::EC2::VPCEndpoint"):
                self.assertNotIn("HumanRoutes", json.dumps(resource))
            if resource["Type"] == "AWS::EC2::SecurityGroupIngress":
                self.assertEqual(
                    resource["Properties"],
                    {
                        "GroupId": ref("GuardSG"),
                        "SourceSecurityGroupId": ref("GuestSG"),
                        "IpProtocol": "tcp",
                        "FromPort": 3128,
                        "ToPort": 3128,
                    },
                )
            if resource["Type"] == "AWS::EC2::SecurityGroupEgress":
                p = resource["Properties"]
                self.assertEqual(p["GroupId"], ref("RelaySG"))
                self.assertEqual(p["DestinationSecurityGroupId"], ref("GuestSG"))
                self.assertIn(p["FromPort"], [22, 9443])
                self.assertEqual(p["FromPort"], p["ToPort"])
        for group in ("RelaySG", "GuardSG"):
            sg = props("perimeter", group)
            self.assertFalse(sg.get("SecurityGroupIngress"))
            self.assertEqual(
                sg["SecurityGroupEgress"],
                [{"FromPort": 443, "ToPort": 443, "IpProtocol": "tcp", "CidrIp": "0.0.0.0/0"}],
            )
        guest = props("perimeter", "GuestSG")
        self.assertEqual(
            guest["SecurityGroupEgress"],
            [
                {
                    "DestinationSecurityGroupId": ref("GuardSG"),
                    "IpProtocol": "tcp",
                    "FromPort": 3128,
                    "ToPort": 3128,
                }
            ],
        )
        self.assertCountEqual(
            guest["SecurityGroupIngress"],
            [
                {"SourceSecurityGroupId": ref("RelaySG"), "IpProtocol": "tcp", "FromPort": port, "ToPort": port}
                for port in [22, 9443]
            ],
        )
        node = props("workstation", "Node")["NetworkInterfaces"][0]
        self.assertEqual(node["GroupSet"], [{"ImportValue": {"Fn::Sub": "${PerimeterStack}-SecurityGroup"}}])
        self.assertEqual(node["SubnetId"], {"ImportValue": {"Fn::Sub": "${PerimeterStack}-Subnet"}})

    def test_single_builder_and_benchmark_disk(self):
        resources = STACKS["synthetic"]["Resources"].values()
        self.assertFalse(any(item["Type"] in ("AWS::EC2::Volume", "AWS::EC2::VolumeAttachment")
                             for item in resources))
        node = props("synthetic", "Node")
        (root,) = node["BlockDeviceMappings"]
        self.assertEqual(root["Ebs"]["VolumeSize"], 500)
        script = node["UserData"]["Fn::Base64"]["Sub"][0]
        self.assertNotIn("MISO_RESTORE", script)
        self.assertNotIn("MISO_DATA_VOLUME_ID", script)

    def test_ownership_and_storage(self):
        stack = STACKS["workstation"]
        node = props("workstation", "Node")
        for name in ("Node",):
            obj = stack["Resources"][name]
            self.assertEqual((obj["DeletionPolicy"], obj["UpdateReplacePolicy"]), ("Retain", "Retain"))
        self.assertIs(node["DisableApiTermination"], True)
        self.assertIs(node["HibernationOptions"]["Configured"], True)
        self.assertEqual(node["InstanceInitiatedShutdownBehavior"], "stop")
        (root,) = node["BlockDeviceMappings"]
        self.assertEqual(root["Ebs"]["VolumeSize"], 500)
        self.assertIs(root["Ebs"]["DeleteOnTermination"], False)
        self.assertIs(root["Ebs"]["Encrypted"], True)
        self.assertNotIn("RestoreSnapshot", stack["Parameters"])
        self.assertTrue(all(r["Type"] not in ("AWS::EC2::Volume", "AWS::EC2::VolumeAttachment")
                            for r in stack["Resources"].values()))
        for name in ("Slot", "Generation", "Owner"):
            self.assertEqual(tags(node)["Miso" + name], ref(name))
        for n in range(256):
            allowed = re.fullmatch(stack["Parameters"]["HostOctet"]["AllowedPattern"], str(n))
            self.assertEqual(bool(allowed), 132 <= n <= 190)
        rules = json.loads((ROOT / "immutable.json").read_text())["Statement"]
        self.assertEqual(
            rules,
            [
                {
                    "Effect": "Allow",
                    "Action": "Update:Delete",
                    "Principal": "*",
                    "Resource": "*",
                    "Condition": {"StringEquals": {"ResourceType": ["AWS::IAM::Policy"]}},
                },
                {
                    "Effect": "Deny",
                    "Action": "Update:*",
                    "Principal": "*",
                    "Resource": "LogicalResourceId/SelfStop",
                }
            ],
        )

    def test_no_ambient_guest_permissions(self):
        stack = STACKS["workstation"]
        role = props("workstation", "GuestRole")
        self.assertFalse(role.get("Policies") or role.get("ManagedPolicyArns"))
        self.assertEqual(props("workstation", "Profile")["Roles"], [ref("GuestRole")])
        self.assertEqual(props("workstation", "Node")["IamInstanceProfile"], ref("Profile"))
        self.assertNotRegex(json.dumps(stack), r"(?i)ssm:|ssmmessages:|s3:|sts:GetSessionToken")
        policies = {key for key, res in stack["Resources"].items() if res["Type"] == "AWS::IAM::Policy"}
        self.assertEqual(policies, {"SelfStop", "EnrollmentGrant"})
        self.assertEqual(stack["Resources"]["EnrollmentGrant"]["Condition"], "Enrolling")
        self.assertEqual(stack["Conditions"]["Enrolling"], {"Equals": [ref("Enrollment"), "open"]})
        self.assertEqual(stack["Parameters"]["Enrollment"]["Default"], "closed")
        (grant,) = props("workstation", "EnrollmentGrant")["PolicyDocument"]["Statement"]
        self.assertEqual(grant["Action"], "secretsmanager:GetSecretValue")
        self.assertEqual(grant["Resource"], ref("EnrollmentSecretArn"))
        (stop,) = props("workstation", "SelfStop")["PolicyDocument"]["Statement"]
        self.assertEqual(stop["Action"], "ec2:StopInstances")
        arn = {"Sub": "arn:aws:ec2:us-east-2:123456789012:instance/${Node}"}
        self.assertEqual(stop["Resource"], arn)
        self.assertEqual(stop["Condition"]["ArnEquals"]["ec2:SourceInstanceARN"], arn)
        for statement in [stop, grant]:
            for name in ("Slot", "Generation", "Owner"):
                self.assertEqual(statement["Condition"]["StringEquals"]["aws:ResourceTag/Miso" + name], ref(name))

    def test_controller_wakes_verified_ids_only(self):
        stack = STACKS["controller"]
        policies = props("controller", "ControllerRole")["Policies"]
        wake, bootstrap, diagnostics = policies
        put, describe, start = wake["PolicyDocument"]["Statement"]
        self.assertEqual(put["Action"], "cloudwatch:PutMetricData")
        self.assertEqual(
            put["Condition"]["StringEquals"],
            {"aws:RequestedRegion": "us-east-2", "cloudwatch:namespace": "Miso/Workstations"},
        )
        self.assertEqual(describe["Action"], "ec2:DescribeInstances")
        condition, start, absent = start["If"]
        self.assertEqual(condition, "HasGuests")
        self.assertEqual(absent, ref("AWS::NoValue"))
        self.assertEqual(stack["Conditions"][condition], {
            "Not": [{"Equals": [{"Join": [",", ref("InstanceArns")]}, "none"]}]
        })
        self.assertEqual(start["Action"], "ec2:StartInstances")
        self.assertEqual(start["Resource"], ref("InstanceArns"))
        self.assertEqual(start["Condition"]["StringEquals"]["aws:ResourceTag/MisoWorkstation"], "managed")
        pattern = stack["Parameters"]["InstanceArns"]["AllowedPattern"]
        arn = "arn:aws:ec2:us-east-2:123456789012:instance/i-123456789abcdef01"
        self.assertRegex(arn, pattern)
        self.assertIsNotNone(re.fullmatch(pattern, "none"))
        for bad in ["*", arn[:-1] + "*", arn.replace("us-east-2", "eu-west-1")]:
            self.assertIsNone(re.fullmatch(pattern, bad))
        self.assertEqual(bootstrap["If"][0], "FetchArtifact")
        self.assertEqual(diagnostics["If"][0], "Diagnostics")
        for key in ("InstallOperatorAgent", "OperatorDiagnostics"):
            self.assertEqual(stack["Parameters"][key]["Default"], "disabled")
        self.assertEqual(stack["Parameters"]["Bootstrap"]["Default"], "closed")
        self.assertNotRegex(json.dumps(policies), r"ec2:(Stop|Terminate|Modify|Run)|iam:|ssm:SendCommand")


if __name__ == "__main__":
    unittest.main()
