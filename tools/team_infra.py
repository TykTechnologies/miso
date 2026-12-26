"""Render the shared controller from the same reviewed private EC2 template."""

import re
from pathlib import Path

import yaml
from team_templates import SLOTS, _TemplateLoader

ROOT = Path(__file__).resolve().parents[1]
NETWORK = "miso-workstations-team-network"
ACCOUNT = "123456789012"
REGION = "us-east-2"
BRONTO_EU = False


def allow(action, resource, **conditions):
    return dict(
        Effect="Allow",
        Action=action,
        Resource=resource,
        **({"Condition": conditions} if conditions else {}),
    )


def policy(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def wake_policy(bucket):
    if not re.fullmatch("[a-z0-9-]{3,63}", bucket):
        raise ValueError("unexpected exchange bucket")
    base = f"arn:aws:s3:::{bucket}/team/shared/v1"
    result = policy(
        allow(
            "cloudwatch:PutMetricData",
            "*",
            StringEquals={
                "aws:RequestedRegion": REGION,
                "cloudwatch:namespace": "Miso/Workstations",
            },
        ),
        allow(
            "ec2:DescribeInstances", "*", StringEquals={"aws:RequestedRegion": REGION}
        ),
        allow(
            "ec2:StartInstances",
            f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/*",
            StringEquals={
                "aws:ResourceTag/MisoWorkstation": "managed",
                "aws:ResourceTag/MisoSlot": list(SLOTS),
                "aws:ResourceTag/MisoGeneration": "g1",
                "aws:ResourceTag/Project": "miso-workstations",
            },
            Null={"aws:ResourceTag/MisoOwner": "false"},
        ),
        allow(["s3:GetObject", "s3:PutObject"], base + "/requests/*"),
        allow("s3:GetObject", base + "/ready/*"),
    )
    if BRONTO_EU:
        result["Statement"].append(allow(
            "ssm:GetParameter",
            f"arn:aws:ssm:{REGION}:{ACCOUNT}:parameter/miso-workstations/controller/teamc1/otlp-ingest",
        ))
    return result


def controller(bucket):
    t = yaml.load(
        (ROOT / "infra/aws/controller.yaml").read_text(), Loader=_TemplateLoader
    )
    t["Parameters"]["BucketName"]["AllowedValues"] = [bucket]
    t["Parameters"]["Generation"]["AllowedValues"] = ["teamc1"]
    t["Parameters"]["PerimeterStack"]["Default"] = "miso-workstations-perimeter-miso"
    t["Parameters"]["PerimeterStack"]["AllowedValues"] = [
        "miso-workstations-perimeter-miso"
    ]
    t["Parameters"]["InstanceArns"]["AllowedPattern"] = "none"
    # Keep prior stack interface. Team grants are fixed at deployment.
    t["Conditions"].pop("HasGuests")
    role = t["Resources"]["ControllerRole"]["Properties"]
    role["Policies"][0]["PolicyDocument"] = wake_policy(bucket)
    node = t["Resources"]["Controller"]["Properties"]
    nic = node["NetworkInterfaces"][0]
    nic["PrivateIpAddress"] = "10.90.41.37"
    nic["GroupSet"] = [{"Fn::ImportValue": NETWORK + "-RelaySecurityGroup"}]
    node["BlockDeviceMappings"][0]["Ebs"]["DeleteOnTermination"] = False
    body = node["UserData"]["Fn::Base64"]["Fn::Sub"]
    body[0] = (
        body[0]
        .replace("${Prefix}.36", "${Prefix}.37")
        .replace(
            'if [[ "$MISO_PRIVATE_IP" == 10.90.41.36 ]]; then',
            'if [[ "$MISO_PRIVATE_IP" == 10.90.41.37 ]]; then',
        )
        .replace(
            "pilot-exchange.py pilot-exchange.service",
            "team-exchange.py team-exchange.service\n  export TEAM_BUCKET='${BucketName}'",
        )
    )
    if BRONTO_EU:
        body[0] = body[0].replace("bash ./install.sh", "BRONTO_EU=1 bash ./install.sh")
    if "team-exchange.py" not in body[0] or "${Prefix}.37" not in body[0]:
        raise ValueError("unexpected controller template")
    return t


def role(principal, name, document):
    return {
        "Type": "AWS::IAM::Role",
        "Properties": {
            "RoleName": name,
            "AssumeRolePolicyDocument": policy(
                {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
            ),
            "Policies": [{"PolicyName": "Miso", "PolicyDocument": document}],
        },
    }


def permissions(bucket, subnet, group, image, urls):
    import team_templates as tm

    prefix = f"arn:aws:s3:::{bucket}"
    aws = f"arn:aws:iam::{ACCOUNT}:"
    access = policy(
        allow("sts:AssumeRole", [tm.worker_role_arn(s) for s in SLOTS]),
        allow(
            "s3:ListBucket",
            prefix,
            StringLike={"s3:prefix": ["team/shared/v1/requests/*"]},
        ),
        allow("s3:GetObject", prefix + "/team/shared/v1/requests/*"),
        allow(["s3:GetObject", "s3:PutObject"], prefix + "/team/shared/v1/ready/*"),
        allow(
            ["cloudformation:DescribeStacks", "cloudformation:GetStackPolicy"],
            f"arn:aws:cloudformation:{REGION}:{ACCOUNT}:stack/miso-workstations-*/*",
        ),
        allow(
            [
                "ec2:DescribeImages",
                "ec2:DescribeInstances",
                "ec2:DescribeInstanceAttribute",
                "ec2:DescribeVolumes",
                "ec2:DescribeNetworkInterfaces",
                "ssm:DescribeInstanceInformation",
            ],
            "*",
            StringEquals={"aws:RequestedRegion": REGION},
        ),
        allow(
            "ec2:GetConsoleOutput",
            f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/*",
            StringEquals={
                "aws:ResourceTag/MisoSlot": list(SLOTS),
                "aws:ResourceTag/MisoWorkstation": "managed",
            },
        ),
        allow(
            [
                "iam:GetRole",
                "iam:GetInstanceProfile",
                "iam:ListRolePolicies",
                "iam:ListAttachedRolePolicies",
                "iam:GetRolePolicy",
            ],
            [
                aws + k + n + "*"
                for k in ["role/", "instance-profile/"]
                for n in ["miso-workstations-controller-team-", "miso-workstations/team/"]
            ],
        ),
    )
    resources = {
        "WorkerRole": role(
            {"Service": "ec2.amazonaws.com"}, "miso-team-provisioner", access
        )
    }
    for s in SLOTS:
        resources["Boundary" + s] = {
            "Type": "AWS::IAM::ManagedPolicy",
            "Properties": {
                "ManagedPolicyName": s + "-g1",
                "Path": "/miso-workstations/team/",
                "PolicyDocument": tm.guest_boundary(s),
            },
        }
        if tm.PRECREATE_PROFILES:
            # No grants until an assignment-specific guest stack installs them.
            name = tm.profile_name(s)
            resources["Guest" + s] = {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "RoleName": name,
                    "Path": tm._guest_path(s),
                    "PermissionsBoundary": {"Ref": "Boundary" + s},
                    "AssumeRolePolicyDocument": tm.guest_trust(),
                    "Tags": [
                        {"Key": "MisoSlot", "Value": s},
                        {"Key": "MisoGeneration", "Value": "g1"},
                    ],
                },
            }
            resources["Profile" + s] = {
                "Type": "AWS::IAM::InstanceProfile",
                "Properties": {
                    "InstanceProfileName": name,
                    "Path": tm._guest_path(s),
                    "Roles": [{"Ref": "Guest" + s}],
                },
            }
        exec_policy = tm.exec_policy(s, image, subnet, group)
        exec_policy["Statement"].append(
            allow("s3:GetObject", [tm._template_object(u) for u in urls[s].values()])
        )
        resources["Execute" + s] = role(
            {"Service": "cloudformation.amazonaws.com"},
            tm.exec_role_arn(s).split("/")[-1],
            exec_policy,
        )
        resources["Submit" + s] = role(
            {"AWS": {"Fn::GetAtt": ["WorkerRole", "Arn"]}},
            tm.worker_role_arn(s).split("/")[-1],
            tm.worker_guest_policy(
                s, urls[s]["create"], tm.exec_role_arn(s), close_url=urls[s]["close"]
            ),
        )
    return {
        "Resources": resources,
        "Outputs": {"WorkerRoleArn": {"Value": {"Fn::GetAtt": ["WorkerRole", "Arn"]}}},
    }


def worker(bucket, group, image, digest):
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("invalid package digest")
    base = controller(bucket)
    resources = base["Resources"]
    instance = resources["Controller"]
    props = instance["Properties"]
    props["ImageId"] = image
    props["IamInstanceProfile"] = {"Ref": "Profile"}
    nic = props["NetworkInterfaces"][0]
    nic["SubnetId"] = {"Fn::ImportValue": "miso-workstations-perimeter-miso-RelaySubnet"}
    nic["GroupSet"] = [group]
    nic["PrivateIpAddress"] = "10.90.41.38"
    props["Tags"] = [
        {"Key": "Name", "Value": "miso-team-worker"},
        {"Key": "MisoWorkstation", "Value": "provisioner"},
    ]
    props["BlockDeviceMappings"][0]["Ebs"]["VolumeSize"] = 16
    import base64

    body = (
        props["UserData"]["Fn::Base64"]["Fn::Sub"][0]
        .split("            export MISO_ENROLLMENT_ARN")[0]
        .split("export MISO_ENROLLMENT_ARN")[0]
    )
    body = (
        body.replace("${AWS::AccountId}", ACCOUNT)
        .replace("${AWS::Region}", REGION)
        .replace("${EnableOperator}", "enabled")
    )
    body += f"""
umask 077
install -d -m 0755 /opt/miso-worker
cd /opt/miso-worker
export TEAM_BUCKET='{bucket}'
for i in {{1..30}}; do
  aws --region us-east-2 s3api get-object --bucket '{bucket}' --key 'team/worker/{digest}.tgz' bundle.tgz >/dev/null && break
  sleep 5
done
echo '{digest}  bundle.tgz' | sha256sum -c -
tar --no-same-owner -xzf bundle.tgz
bash install-worker.sh
"""
    props["UserData"] = base64.b64encode(body.encode()).decode()
    bootstrap = {
        "Type": "AWS::IAM::Policy",
        "Condition": "Setup",
        "Properties": {
            "Roles": ["miso-team-provisioner"],
            "PolicyName": "Bootstrap",
            "PolicyDocument": policy(
                allow(
                    "s3:GetObject", f"arn:aws:s3:::{bucket}/team/worker/{digest}.tgz"
                ),
                allow(
                    [
                        "ssm:UpdateInstanceInformation",
                        "ssmmessages:CreateControlChannel",
                        "ssmmessages:OpenControlChannel",
                        "ssmmessages:CreateDataChannel",
                        "ssmmessages:OpenDataChannel",
                    ],
                    "*",
                ),
            ),
        },
    }
    return {
        "Parameters": {
            "Install": {
                "Type": "String",
                "AllowedValues": ["open", "closed"],
                "Default": "closed",
            }
        },
        "Conditions": {"Setup": {"Fn::Equals": [{"Ref": "Install"}, "open"]}},
        "Resources": {
            "Profile": {
                "Type": "AWS::IAM::InstanceProfile",
                "Properties": {"Roles": ["miso-team-provisioner"]},
            },
            "Bootstrap": bootstrap,
            "Worker": instance,
        },
        "Outputs": {"InstanceId": {"Value": {"Ref": "Worker"}}},
    }
