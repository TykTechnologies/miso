"""Offline CloudFormation templates and guest IAM boundaries for the team pool.

Install each boundary separately under the fixed per-slot policy ARN. Publish the reviewed
rendered JSON immutably and keep the workstation stack policy from immutable.json.
The deployment role must enforce the template, boundary and approved sealed AMI.
"""

import hashlib
import json
import re
from pathlib import Path

import yaml

WORKSTATION = Path(__file__).resolve().parents[1] / "infra/aws/workstation.yaml"
ACCOUNT = "123456789012"
REGION = "us-east-2"
PERIMETER = "miso-workstations-perimeter-miso"
SLOTS = {f"miso{n:02d}": str(n + 132) for n in range(2, 22)}
EC2 = f"arn:aws:ec2:{REGION}:{ACCOUNT}:"
IAM = f"arn:aws:iam::{ACCOUNT}:"
INSTANCE = EC2 + "instance/"
IMAGE_DIR = WORKSTATION.parents[2] / "image"
TEAM_GROUP = "miso-workstations-team-network-SecurityGroup"
CONTROLLER = "10.90.41.37"


class _TemplateLoader(yaml.SafeLoader):
    """Expand the workstation YAML's short intrinsic tags to JSON form."""


def _intrinsic(loader, name, node):
    if name not in {
        "Ref",
        "Sub",
        "GetAtt",
        "ImportValue",
        "Join",
        "FindInMap",
        "If",
        "Not",
        "Equals",
    }:
        raise ValueError(f"unexpected CloudFormation function {name}")
    value = {
        "scalar": loader.construct_scalar,
        "sequence": loader.construct_sequence,
        "mapping": loader.construct_mapping,
    }[node.id](node)
    if name == "GetAtt" and isinstance(value, str):
        value = value.split(".", 1)
    return {name if name == "Ref" else f"Fn::{name}": value}


_TemplateLoader.add_multi_constructor("!", _intrinsic)


def _check_slot(slot):
    if not isinstance(slot, str) or slot not in SLOTS:
        raise ValueError("expected a team slot from miso02 through miso21")


def guest_boundary_arn(slot):
    _check_slot(slot)
    return f"arn:aws:iam::{ACCOUNT}:policy/miso-workstations/team/{slot}-g1"


def _secret_prefix(slot):
    return f"arn:aws:secretsmanager:{REGION}:{ACCOUNT}:secret:miso-workstations/{slot}/g1/bootstrap-"


def _check_image(image_id):
    if not isinstance(image_id, str) or not re.fullmatch(r"ami-[a-f0-9]{17}", image_id):
        raise ValueError("expected a sealed AMI ID")


def render(slot, image_id, boundary_arn, *, closed=False):
    """Pin a reviewed AMI and boundary. Use the closure-only variant for every update."""
    _check_image(image_id)
    if boundary_arn != guest_boundary_arn(slot):
        raise ValueError("unexpected guest boundary")

    template = yaml.load(WORKSTATION.read_text(), Loader=_TemplateLoader)
    template.setdefault("Rules", {})["TeamDeployment"] = {
        "Assertions": [
            {"Assert": {"Fn::Equals": [{"Ref": "AWS::Region"}, REGION]}},
            {"Assert": {"Fn::Equals": [{"Ref": "AWS::AccountId"}, ACCOUNT]}},
        ]
    }
    params = template["Parameters"]
    fixed = {
        "PerimeterStack": PERIMETER,
        "ImageId": image_id,
        "HostOctet": SLOTS[slot],
        "Slot": slot,
        "Generation": "g1",
        "Size": "standard",
        "RootThroughput": 125,
        "RestoreSnapshot": "",
    }
    if params.keys() != fixed.keys() | {"Owner", "EnrollmentSecretArn", "Enrollment"}:
        raise ValueError("unexpected workstation parameters")
    for key, value in fixed.items():
        params[key]["AllowedValues"] = [value]
    params["RestoreSnapshot"]["AllowedPattern"] = "^$"
    params["RestoreSnapshot"]["Description"] = "Team deployments require a fresh data volume."
    params["Owner"]["AllowedPattern"] = "[0-9a-f]{32}"
    params["EnrollmentSecretArn"]["AllowedPattern"] = _secret_prefix(slot) + "[A-Za-z0-9]{6}"
    params["Enrollment"]["AllowedValues"] = ["closed"] if closed else ["open", "closed"]

    resources = template["Resources"]
    del resources["Data"]["Properties"]["SnapshotId"]
    del template["Conditions"]["Recovery"]
    role = resources["GuestRole"]["Properties"]
    role["PermissionsBoundary"] = boundary_arn
    role["Path"] = resources["Profile"]["Properties"]["Path"] = _guest_path(slot)
    node = resources["Node"]["Properties"]
    node["NetworkInterfaces"][0]["GroupSet"] = [{"Fn::ImportValue": TEAM_GROUP}]
    script, variables = node["UserData"]["Fn::Base64"]["Fn::Sub"]
    script = _replace_once(
        script, "MISO_CONTROLLER_IP='${Prefix}.36'", f"MISO_CONTROLLER_IP='{CONTROLLER}'"
    )
    script = _replace_once(
        script, "exec /usr/local/sbin/miso-first-boot", "[[ '${Prefix}' == 10.90.41 ]] || exit 1"
    )
    # Keep shell substitutions in the embedded scripts outside Fn::Sub.
    node["UserData"] = {
        "Fn::Base64": {"Fn::Join": ["", [{"Fn::Sub": [script, variables]}, _team_boot()]]}
    }
    # Secrets Manager appends a random six-character suffix on creation. Pin
    # that exact generation of the secret without making the boundary mutable.
    role["Tags"].append(
        {
            "Key": "MisoBootstrapSuffix",
            "Value": {
                "Fn::Select": [1, {"Fn::Split": ["/bootstrap-", {"Ref": "EnrollmentSecretArn"}]}]
            },
        }
    )
    return template


def guest_boundary(slot):
    """Return the maximum guest permissions. EnrollmentGrant controls the read window."""
    _check_slot(slot)
    tags = {
        "aws:ResourceTag/MisoSlot": slot,
        "aws:ResourceTag/MisoGeneration": "g1",
        "aws:ResourceTag/MisoOwner": "${aws:PrincipalTag/MisoOwner}",
        "aws:PrincipalTag/MisoSlot": slot,
        "aws:PrincipalTag/MisoGeneration": "g1",
    }
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "ec2:StopInstances",
                "Resource": INSTANCE + "*",
                "Condition": {
                    "ArnEquals": {"ec2:SourceInstanceARN": INSTANCE + "${ec2:InstanceID}"},
                    "StringEquals": {**tags, "aws:ResourceTag/MisoWorkstation": "managed"},
                },
            },
            {
                "Effect": "Allow",
                "Action": "secretsmanager:GetSecretValue",
                "Resource": _secret_prefix(slot) + "${aws:PrincipalTag/MisoBootstrapSuffix}",
                "Condition": {
                    "StringEquals": {**tags, "aws:ResourceTag/Project": "miso-workstations"}
                },
            },
        ],
    }


def _guest_path(slot):
    return f"/miso-workstations/team/{slot}-g1/"


def _replace_once(body, old, new):
    if body.count(old) != 1:
        raise ValueError("unexpected workstation bootstrap source")
    return body.replace(old, new)


def _team_boot():
    # Run the reviewed variants once in a root-only directory. The sealed
    # miso-enroll admit service requires no changes to check grant revocation.
    boot = _replace_once(
        (IMAGE_DIR / "first-boot.sh").read_text(),
        r"$MISO_CONTROLLER_IP =~ ^10\.[0-9]+\.[0-9]+\.36$",
        f"$MISO_CONTROLLER_IP == {CONTROLLER}",
    )
    boot = _replace_once(
        boot, "/usr/local/sbin/miso-enroll", "/usr/bin/python3 /run/miso-team/enroll.py"
    )
    enroll = _replace_once(
        (IMAGE_DIR / "enroll.py").read_text(),
        "controller.packed[3] == 36",
        f'str(controller) == "{CONTROLLER}"',
    )
    return (
        "install -d -m0700 /run/miso-team\n"
        "cat > /run/miso-team/enroll.py <<'MISO_TEAM_ENROLL'\n"
        + enroll
        + "MISO_TEAM_ENROLL\n"
        + "cat > /run/miso-team/first-boot.sh <<'MISO_TEAM_BOOT'\n"
        + boot
        + "MISO_TEAM_BOOT\nexec /bin/bash /run/miso-team/first-boot.sh\n"
    )


def exec_role_arn(slot):
    _check_slot(slot)
    return IAM + f"role/miso-team-{slot}-exec"


def worker_role_arn(slot):
    _check_slot(slot)
    return IAM + f"role/miso-team-{slot}-submit"


def _allow(actions, resource, **conditions):
    statement = {"Effect": "Allow", "Action": actions, "Resource": resource}
    if conditions:
        statement["Condition"] = conditions
    return statement


def _policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def exec_policy(slot, image_id, subnet_id, sg_id):
    """Policy for a per-slot role trusted only by CloudFormation.

    The stack retains its instance and volumes. IAM cleanup on rollback is
    restricted to this slot. No custom KMS key or snapshot recovery is supported.
    """
    _check_slot(slot)
    _check_image(image_id)
    for value, prefix in ((subnet_id, "subnet"), (sg_id, "sg")):
        if not isinstance(value, str) or not re.fullmatch(prefix + r"-[a-f0-9]{17}", value):
            raise ValueError(f"invalid {prefix} ID")
    role = IAM + "role" + _guest_path(slot) + "*"
    profile = IAM + "instance-profile" + _guest_path(slot) + "*"
    subnet = EC2 + "subnet/" + subnet_id
    instance = INSTANCE + "*"
    volume = EC2 + "volume/*"
    tags = {"MisoSlot": slot, "MisoGeneration": "g1"}
    requested = {"aws:RequestTag/" + k: v for k, v in tags.items()}
    existing = {"aws:ResourceTag/" + k: v for k, v in tags.items()}
    return _policy(
        _allow(
            "iam:CreateRole", role, ArnEquals={"iam:PermissionsBoundary": guest_boundary_arn(slot)}
        ),
        _allow(
            [
                "iam:GetRole",
                "iam:GetRolePolicy",
                "iam:ListRolePolicies",
                "iam:ListAttachedRolePolicies",
                "iam:TagRole",
                "iam:PutRolePolicy",
                "iam:DeleteRolePolicy",
                "iam:DeleteRole",
            ],
            role,
        ),
        _allow("iam:PassRole", role, StringEquals={"iam:PassedToService": "ec2.amazonaws.com"}),
        _allow(
            [
                "iam:CreateInstanceProfile",
                "iam:GetInstanceProfile",
                "iam:AddRoleToInstanceProfile",
                "iam:RemoveRoleFromInstanceProfile",
                "iam:DeleteInstanceProfile",
                "iam:TagInstanceProfile",
            ],
            profile,
        ),
        _allow(
            [
                "ec2:DescribeImages",
                "ec2:DescribeInstances",
                "ec2:DescribeInstanceStatus",
                "ec2:DescribeInstanceAttribute",
                "ec2:DescribeInstanceCreditSpecifications",
                "ec2:DescribeIamInstanceProfileAssociations",
                "ec2:DescribeNetworkInterfaces",
                "ec2:DescribeSubnets",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeVpcs",
                "ec2:DescribeVolumes",
                "ec2:DescribeVolumeAttribute",
                "ec2:DescribeTags",
                "ssm:DescribeAssociation",
                "ssm:ListAssociations",
            ],
            "*",
            StringEquals={"aws:RequestedRegion": REGION},
        ),
        _allow(
            "ec2:RunInstances",
            [
                f"arn:aws:ec2:{REGION}::image/{image_id}",
                subnet,
                EC2 + "security-group/" + sg_id,
            ],
        ),
        _allow(
            "ec2:RunInstances",
            EC2 + "network-interface/*",
            ArnEquals={"ec2:Subnet": subnet},
            BoolIfExists={"ec2:AssociatePublicIpAddress": "false"},
        ),
        _allow(
            "ec2:RunInstances",
            instance,
            StringEquals={
                **requested,
                "aws:RequestTag/MisoWorkstation": "managed",
                "ec2:InstanceType": "m6a.2xlarge",
                "ec2:MetadataHttpTokens": "required",
            },
            ArnLike={"ec2:InstanceProfile": profile},
        ),
        _allow(
            "ec2:RunInstances",
            volume,
            Bool={"ec2:Encrypted": "true"},
            StringEquals={"ec2:VolumeType": "gp3"},
            NumericEquals={"ec2:VolumeSize": 128},
        ),
        _allow(
            "ec2:CreateVolume",
            volume,
            Bool={"ec2:Encrypted": "true"},
            NumericEquals={"ec2:VolumeSize": 172},
            StringEquals={
                **requested,
                "aws:RequestTag/MisoWorkstation": "durable-data",
                "ec2:VolumeType": "gp3",
            },
            Null={"ec2:ParentSnapshot": "true"},
        ),
        _allow(
            "ec2:CreateTags",
            [instance, volume],
            StringEquals={"ec2:CreateAction": ["CreateVolume", "RunInstances"]},
        ),
        _allow(
            "ec2:AttachVolume",
            instance,
            StringEquals={**existing, "aws:ResourceTag/MisoWorkstation": "managed"},
        ),
        _allow(
            "ec2:AttachVolume",
            volume,
            StringEquals={**existing, "aws:ResourceTag/MisoWorkstation": "durable-data"},
        ),
    )


def _template_object(url):
    match = isinstance(url, str) and re.fullmatch(
        r"https://([a-z0-9][a-z0-9-]{1,61}[a-z0-9])\.s3\.us-east-2\.amazonaws\.com/"
        r"(team/templates/[a-f0-9]{64}\.json)",
        url,
    )
    if not match:
        raise ValueError("expected an immutable team template URL")
    return f"arn:aws:s3:::{match[1]}/{match[2]}"


def worker_guest_policy(slot, template_url, exec_role_arn, *, close_url=None):
    """Per-slot submission role. Omitting the closure template fails closed.

    Both writes must pass explicit TemplateURL and RoleARN. Independently verify
    the content hashes before publication and prohibit overwrites of either key.
    A separate read-only policy supplies the worker's inventory permissions.
    """
    _check_slot(slot)
    if exec_role_arn != IAM + f"role/miso-team-{slot}-exec":
        raise ValueError("unexpected execution role")
    if not close_url or close_url == template_url:
        raise ValueError("a distinct closure-only template URL is required")
    objects = [_template_object(url) for url in (template_url, close_url)]
    if objects[0].split("/")[0] != objects[1].split("/")[0]:
        raise ValueError("unexpected closure template bucket")
    stack = f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/miso-workstations-{slot}-g1/*"
    secret = _secret_prefix(slot) + "??????"
    tags = {
        "aws:RequestTag/Project": "miso-workstations",
        "aws:RequestTag/MisoSlot": slot,
        "aws:RequestTag/MisoGeneration": "g1",
    }
    return _policy(
        _allow("s3:GetObject", objects, StringEquals={"s3:ResourceAccount": ACCOUNT}),
        _allow(
            "iam:PassRole",
            exec_role_arn,
            StringEquals={"iam:PassedToService": "cloudformation.amazonaws.com"},
        ),
        _allow(
            "cloudformation:CreateStack",
            stack,
            StringEquals={
                "cloudformation:TemplateUrl": template_url,
                "cloudformation:RoleArn": exec_role_arn,
                "aws:RequestTag/Project": "miso-workstations",
            },
        ),
        _allow(
            "cloudformation:UpdateStack",
            stack,
            StringEquals={
                "cloudformation:TemplateUrl": close_url,
                "cloudformation:RoleArn": exec_role_arn,
                "aws:ResourceTag/Project": "miso-workstations",
            },
        ),
        _allow(
            ["secretsmanager:CreateSecret", "secretsmanager:TagResource"],
            secret,
            StringEquals=tags,
            StringLike={"aws:RequestTag/MisoOwner": "?" * 32},
            StringEqualsIfExists={"aws:ResourceTag/MisoOwner": "${aws:RequestTag/MisoOwner}"},
            **{
                "ForAllValues:StringEquals": {
                    "aws:TagKeys": ["Project", "MisoSlot", "MisoGeneration", "MisoOwner"]
                }
            },
        ),
    )


def fleet_digest():
    """Hash open and closed guest templates using a stable, synthetic image."""
    hashes = {}
    for slot in SLOTS:
        for closed in (False, True):
            body = render(slot, "ami-0123456789abcdef0", guest_boundary_arn(slot), closed=closed)
            encoded = json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
            hashes[slot + str(closed)] = hashlib.sha256(encoded).hexdigest()
    return hashlib.sha256((json.dumps(hashes, sort_keys=True) + "\n").encode()).hexdigest()


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Compare all team guest templates offline.")
    parser.add_argument("--check", required=True, help="Reviewed SHA-256 for all open and closed templates")
    expected = parser.parse_args().check
    actual = fleet_digest()
    if actual != expected:
        raise SystemExit(f"Guest templates differ from the reviewed fleet. Computed SHA-256 {actual}")
    print(f"Verified {2 * len(SLOTS)} guest templates.")
