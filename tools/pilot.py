"""Deploy one reviewed pilot assignment or audit the enrolled fleet.
No delete, detach, termination, replacement or tag-management commands.
"""

import argparse
import base64
import hashlib
import json
import re
import time
from pathlib import Path

import enroll
import yaml
from enroll import MAX_FLEET

ROOT = Path(__file__).resolve().parents[1]
AWS = ROOT / "infra/aws"
ACCOUNT = "123456789012"
REGION = "us-east-2"
PROJECT = "miso-workstations"
CONTROLLER = PROJECT + "-controller"
PERIMETER = PROJECT + "-perimeter"
FOUNDATION = PROJECT + "-foundation"
PREFIX = "10.90.40"


def isolated():
    return CONTROLLER == PROJECT + "-controller-miso"


def require(ok, why):
    if not ok:
        raise ValueError(why)


def tags(values):
    return [{"Key": k, "Value": v} for k, v in values.items()]


def connect(name, *, credentials=None):
    import boto3
    from botocore.config import Config

    auth = {}
    if credentials is not None:
        auth = {
            "aws_access_key_id": credentials["AccessKeyId"],
            "aws_secret_access_key": credentials["SecretAccessKey"],
            "aws_session_token": credentials["SessionToken"],
        }
    return boto3.client(
        name,
        config=Config(region_name=REGION, ignore_configured_endpoint_urls=True),
        **auth,
    )


def stack(name):
    return cf.describe_stacks(StackName=name)["Stacks"][0]


def outputs(st):
    return {v["OutputKey"]: v["OutputValue"] for v in st["Outputs"]}


def wait(name, state, *, settling=False):
    for _ in range(100):
        current = stack(name)
        status = current["StackStatus"]
        if status == state + "_COMPLETE":
            return current
        # A rollback is a failed write, but its settled state is safe to
        # re-inspect for temporary grants during interrupted registration.
        if settling and state == "UPDATE" and status == "UPDATE_ROLLBACK_COMPLETE":
            return current
        if not status.startswith(state + "_") or not status.endswith("_IN_PROGRESS"):
            raise RuntimeError(f"{name} {status}")
        time.sleep(6)
    raise TimeoutError(name)


def team_network():
    require(enroll.TEAM, "not a team worker")
    name = PROJECT + "-team-network"
    network = stack(name)
    require(
        network["StackName"] == name
        and network["StackStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE"),
        "unexpected team network",
    )
    return outputs(network)


def team_templates(root, slot):
    if not enroll.TEAM:
        return None
    import team_templates as templates

    urls = enroll.read_object(root / "templates.json")
    require(
        set(urls) == set(templates.SLOTS) and slot in urls,
        "unexpected template inventory",
    )
    prefix = (
        "https://"
        + team_network()["BucketName"]
        + ".s3."
        + REGION
        + ".amazonaws.com/team/templates/"
    )
    seen = set()
    for name, pair in urls.items():
        require(
            isinstance(pair, dict) and set(pair) == {"create", "close"},
            "unexpected template pair",
        )
        for url in pair.values():
            require(
                isinstance(url, str) and url.startswith(prefix) and url not in seen,
                "unexpected team template source",
            )
            seen.add(url)
        # Reuse the same checks as the per-slot IAM grants.
        templates.worker_guest_policy(
            name, pair["create"], templates.exec_role_arn(name), close_url=pair["close"]
        )
    return urls[slot]


def submit(slot):
    """Short-lived credentials stay local to the two guest write operations."""
    import team_templates as templates

    require(enroll.TEAM, "not a team worker")
    assumed = connect("sts").assume_role(
        RoleArn=templates.worker_role_arn(slot), RoleSessionName="miso-team"
    )
    return assumed["Credentials"]


def create(name, template, params, ident, material, *, checkpoint=None, urls=None, defer_wait=False):
    slot, gen = ident["MisoSlot"], ident["MisoGeneration"]
    for value in [slot, gen]:
        require(re.fullmatch("[a-z0-9][a-z0-9-]{0,23}", value), "invalid label")
    if enroll.TEAM:
        import team_templates as templates

        require(
            template == "workstation"
            and slot in templates.SLOTS
            and gen == "g1"
            and name == f"{PROJECT}-{slot}-g1"
            and checkpoint is not None
            and params["Slot"] == slot
            and params["HostOctet"] == templates.SLOTS[slot]
            and params["PerimeterStack"] == PERIMETER
            and params["Size"] == "standard"
            and params["RootThroughput"] == "125"
            and params["Enrollment"] == "open"
            and urls,
            "unexpected team launch",
        )
        creds = submit(slot)
        secrets = connect("secretsmanager", credentials=creds)
        writer = connect("cloudformation", credentials=creds)
        opts = {"TemplateURL": urls["create"], "RoleARN": templates.exec_role_arn(slot)}
    else:
        secrets, writer = sm, cf
        opts = {"TemplateBody": (AWS / f"{template}.yaml").read_text()}
    if checkpoint:
        checkpoint("launch", name)
    secret = secrets.create_secret(
        Name=f"{PROJECT}/{slot}/{gen}/bootstrap",
        Tags=tags(dict(ident, Project=PROJECT)),
        SecretString=json.dumps(material),
    )
    if checkpoint:
        checkpoint("secret", secret["ARN"])
    if enroll.TEAM and templates.PRECREATE_PROFILES:
        templates.bind_profile(connect("iam", credentials=creds), slot, ident["MisoOwner"], secret["ARN"])
        checkpoint("bound", slot)
    params["EnrollmentSecretArn"] = secret["ARN"]
    if template == "workstation":
        opts["StackPolicyBody"] = (AWS / "immutable.json").read_text()
    created = writer.create_stack(
        StackName=name,
        Parameters=[
            {"ParameterKey": k, "ParameterValue": v} for k, v in params.items()
        ],
        Capabilities=["CAPABILITY_IAM"],
        EnableTerminationProtection=True,
        Tags=tags({"Project": PROJECT}),
        **opts,
    )
    if checkpoint:
        checkpoint("stack", created["StackId"])
    if template == "controller" or (enroll.TEAM and defer_wait):
        # Bind interrupted enrollment cleanup to this creation, never a namesake.
        return created["StackId"]
    print("Creating", name, flush=True)
    current = wait(name, "CREATE")
    print(name, outputs(current)["InstanceId"], flush=True)
    return current


def close(current, *, urls=None, defer_wait=False, **keys):
    require(current["EnableTerminationProtection"], "not protected")
    require(
        {"Key": "Project", "Value": PROJECT} in current["Tags"], "not a pilot stack"
    )
    params = current["Parameters"]
    changed = {
        p["ParameterKey"]
        for p in params
        if p["ParameterKey"] in keys and p["ParameterValue"] != keys[p["ParameterKey"]]
    }
    if not changed:
        return
    if enroll.TEAM:
        import team_templates as templates

        params_by_name = {p["ParameterKey"]: p["ParameterValue"] for p in params}
        slot = params_by_name.get("Slot")
        require(
            slot in templates.SLOTS
            and keys == {"Enrollment": "closed"}
            and urls
            and current["StackName"] == f"{PROJECT}-{slot}-g1"
            and params_by_name.get("Generation") == "g1"
            and params_by_name.get("Enrollment") == "open"
            and current["RoleARN"] == templates.exec_role_arn(slot),
            "only a team guest bootstrap can be closed",
        )
        writer = connect("cloudformation", credentials=submit(slot))
        opts = {"TemplateURL": urls["close"], "RoleARN": templates.exec_role_arn(slot)}
    else:
        writer, opts = cf, {"UsePreviousTemplate": True}
    writer.update_stack(
        StackName=current["StackId"],
        **opts,
        Capabilities=["CAPABILITY_IAM"],
        Parameters=[
            {"ParameterKey": k, "ParameterValue": keys[k]}
            if k in keys
            else {"ParameterKey": k, "UsePreviousValue": True}
            for k in [p["ParameterKey"] for p in params]
        ],
    )
    if enroll.TEAM and defer_wait:
        return
    wait(current["StackId"], "UPDATE")
    print("Closed", sorted(changed), flush=True)


def console_has(instance, marker):
    return marker in ec2.get_console_output(InstanceId=instance, Latest=True).get("Output", "")


def check_console(instance, marker):
    for _ in range(80):
        if console_has(instance, marker):
            print(instance, marker, flush=True)
            return
        time.sleep(8)
    raise TimeoutError(f"marker missing on {instance} for {marker}")


def check_generation(seat):
    st = stack(f"{PROJECT}-{seat['Slot']}-{seat['Generation']}")
    params = {p["ParameterKey"]: p["ParameterValue"] for p in st["Parameters"]}
    require(
        params["Owner"] == seat["Owner"]
        and params["Generation"] == seat["Generation"]
        and params["Slot"] == seat["Slot"]
        and params["Size"] == seat["Size"]
        and seat["IP"] == PREFIX + "." + params["HostOctet"]
        and (not (isolated() or enroll.TEAM) or params["PerimeterStack"] == PERIMETER),
        "seat mismatch",
    )
    guest_id = outputs(st)["InstanceId"]
    require(
        st.get("EnableTerminationProtection")
        and st["StackStatus"]
        in ("CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE")
        and re.fullmatch("i-[a-f0-9]{17}", guest_id),
        "unprotected or incomplete guest assignment",
    )
    (reservation,) = ec2.describe_instances(InstanceIds=[guest_id])["Reservations"]
    (host,) = reservation["Instances"]
    expected = {
        "Project": PROJECT,
        "aws:cloudformation:stack-id": st["StackId"],
        "MisoWorkstation": "managed",
        **{"Miso" + k: seat[k] for k in ("Owner", "Slot", "Generation")},
    }
    labels = {t["Key"]: t["Value"] for t in host["Tags"]}
    require(
        reservation["OwnerId"] == ACCOUNT
        and host["InstanceId"] == guest_id
        and host["PrivateIpAddress"] == seat["IP"]
        and not host.get("PublicIpAddress")
        and expected.items() <= labels.items(),
        "guest instance does not match assignment",
    )
    if enroll.TEAM:
        import team_templates as templates

        require(
            st["StackName"] == f"{PROJECT}-{seat['Slot']}-g1"
            and st["RoleARN"] == templates.exec_role_arn(seat["Slot"])
            and params["RootThroughput"] == "125"
            and not params.get("RestoreSnapshot")
            and host["InstanceType"] == "m6a.2xlarge"
            and host["ImageId"] == params["ImageId"]
            and host["SecurityGroups"]
            and len(host["SecurityGroups"]) == 1
            and host["SecurityGroups"][0]["GroupId"]
            == team_network()["SecurityGroupId"],
            "unexpected team guest",
        )
    return st, params, host


def controller_image(image):
    # Controller bootstrap material must only reach a reviewed Amazon base.
    (info,) = ec2.describe_images(Owners=["amazon"], ImageIds=[image])["Images"]
    require(
        info["ImageId"] == image
        and info["State"] == "available"
        and info["Architecture"] == "x86_64"
        and info["RootDeviceType"] == "ebs"
        and re.fullmatch(
            r"al2023-ami-2023[.][0-9.]+-kernel-[0-9.]+-x86_64", info["Name"]
        ),
        "expected the pinned Amazon Linux 2023 x86_64 base",
    )


def verify_guest_image(info):
    # A previously tested dual-disk AMI expects an attachment that never
    # appears on a single-volume stack. Reject it before writing a secret.
    labels = {t["Key"]: t["Value"] for t in info["Tags"]}
    disks = info.get("BlockDeviceMappings", [])
    require(
        info["Public"] is False and info["State"] == "available"
        and labels.get("MisoWorkstation") == "image"
        and labels.get("MisoImageState") == "tested"
        and labels.get("MisoDiskLayout") == "root-500-v1"
        and len(disks) == 1
        and info.get("RootDeviceName") == disks[0].get("DeviceName") == "/dev/xvda"
        and disks[0].get("Ebs", {}).get("Encrypted") is True
        and disks[0]["Ebs"].get("VolumeSize") == 500
        and disks[0]["Ebs"].get("VolumeType") == "gp3"
        and disks[0]["Ebs"].get("SnapshotId"),
        "expected a tested private single-disk AMI",
    )


def deploy_guest(
    directory, seat, image, throughput, *, checkpoint=None, max_seats=5, urls=None, defer_wait=False
):
    (info,) = ec2.describe_images(Owners=["self"], ImageIds=[image])["Images"]
    verify_guest_image(info)
    occupied = [
        i
        for page in ec2.get_paginator("describe_instances").paginate(
            Filters=[
                {"Name": "tag:Project", "Values": [PROJECT]},
                {
                    "Name": "tag:MisoWorkstation",
                    "Values": [
                        "managed",
                        "synthetic",
                        "validation-private",
                        "private-validation",
                    ],
                },
                {
                    "Name": "instance-state-name",
                    "Values": ["pending", "running", "stopping", "stopped"],
                },
            ]
        )
        for r in page["Reservations"]
        for i in r["Instances"]
    ]
    if checkpoint:
        checkpoint("inventory", occupied)
    if enroll.TEAM:
        require(
            checkpoint is not None and len(enroll.TEAM_POOL) <= max_seats <= len(enroll.TEAM_POOL) + 2,
            "missing team inventory gate",
        )
    require(len(occupied) < max_seats <= MAX_FLEET, "pilot full")
    for i in occupied:
        existing = {t["Key"]: t["Value"] for t in i["Tags"]}
        if existing["MisoWorkstation"] != "managed":
            continue
        require(
            existing["MisoSlot"] != seat["Slot"]
            and existing["MisoOwner"] != seat["Owner"],
            "occupied",
        )
    slot, gen = seat["Slot"], seat["Generation"]
    params = {
        "PerimeterStack": PERIMETER,
        "ImageId": image,
        "Slot": slot,
        "Generation": gen,
        "Owner": seat["Owner"],
        "HostOctet": seat["IP"].split(".")[-1],
        "Size": seat["Size"],
        "RootThroughput": str(throughput),
        "Enrollment": "open",
    }
    return create(
        f"{PROJECT}-{slot}-{gen}",
        "workstation",
        params,
        {"MisoSlot": slot, "MisoGeneration": gen, "MisoOwner": seat["Owner"]},
        json.loads((directory / "guest.json").read_bytes()),
        checkpoint=checkpoint,
        urls=urls,
        defer_wait=defer_wait,
    )


def admit(seat):
    current, params, _ = check_generation(seat)
    instance = outputs(current)["InstanceId"]
    check_console(instance, "MISO_ENROLLED")
    if params["Enrollment"] == "open":
        close(current, Enrollment="closed")
    check_console(instance, "MISO_SSH_ADMITTED")


def guest_arns(seats):
    if isolated():
        if seats == []:
            return "none"
        require(len(seats) == 1, "unexpected isolated fleet")
        enroll.validate_owner(seats[0], enrolled=True)
    require(1 <= len(seats) <= MAX_FLEET, "invalid seat count")
    ids = []
    for seat in seats:
        guest, assignment, _ = check_generation(seat)
        guest_id = outputs(guest)["InstanceId"]
        require(
            assignment["Enrollment"] == "closed"
            and seat.get("Instance", guest_id) == guest_id
            and guest_id not in ids,
            "unexpected or duplicate guest assignment",
        )
        ids.append(guest_id)
    return ",".join(f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/{i}" for i in ids)


def verify_profile(host, role_arn):
    profile = host["IamInstanceProfile"]["Arn"]
    actual = connect("iam").get_instance_profile(
        InstanceProfileName=profile.split("/")[-1]
    )["InstanceProfile"]
    require(
        actual["Arn"] == profile and [r["Arn"] for r in actual["Roles"]] == [role_arn],
        "unexpected instance role",
    )


def controller_state(seats, gen, instance, stack_id=None):
    expected = "none" if enroll.TEAM else guest_arns(seats)
    st = stack(CONTROLLER if stack_id is None else stack_id)
    params = {p["ParameterKey"]: p["ParameterValue"] for p in st["Parameters"]}
    out = outputs(st)
    require(
        st["StackName"] == CONTROLLER
        and st.get("EnableTerminationProtection")
        and {"Key": "Project", "Value": PROJECT} in st["Tags"]
        and st["StackStatus"]
        in ("CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE")
        and params["InstanceArns"] == expected
        and params["Generation"] == gen
        and params["Bootstrap"] in ("open", "closed")
        and params["OperatorDiagnostics"] in ("enabled", "disabled")
        and out["InstanceId"] == instance
        and out["RelayIp"] == enroll.controller_ip()
        and (
            not enroll.TEAM
            or (params["PerimeterStack"] == PERIMETER and gen == "teamc1")
        )
        and (
            not isolated()
            or (params["PerimeterStack"] == PERIMETER and gen == "misoc1")
        )
        and re.fullmatch("i-[a-f0-9]{17}", instance),
        "unexpected controller assignment or incomplete stack",
    )
    (reservation,) = ec2.describe_instances(InstanceIds=[instance])["Reservations"]
    (host,) = reservation["Instances"]
    labels = {t["Key"]: t["Value"] for t in host["Tags"]}
    require(
        reservation["OwnerId"] == ACCOUNT
        and host["InstanceId"] == instance
        and host["PrivateIpAddress"] == out["RelayIp"]
        and labels["aws:cloudformation:stack-id"] == st["StackId"]
        and labels["MisoWorkstation"] == "controller"
        and labels["MisoGeneration"] == gen
        and labels["Project"] == PROJECT,
        "unexpected controller instance",
    )
    if enroll.TEAM:
        network = team_network()
        require(
            params["BucketName"] == network["BucketName"]
            and len(host["SecurityGroups"]) == 1
            and host["SecurityGroups"][0]["GroupId"] == network["RelaySecurityGroupId"],
            "unexpected team controller network",
        )
    verify_profile(host, out["ControllerRoleArn"])
    return st, params, host


def wake_policy(guest_arn):
    template = yaml.load((AWS / "controller.yaml").read_text(), Loader=yaml.BaseLoader)
    policies = template["Resources"]["ControllerRole"]["Properties"]["Policies"]
    (policy,) = [
        p
        for p in policies
        if isinstance(p, dict) and p.get("PolicyName") == "WakeApprovedWorkstations"
    ]
    document = policy["PolicyDocument"]
    # BaseLoader preserves !Ref's scalar, not the resolved CommaDelimitedList.
    condition, start, absent = document["Statement"].pop()
    require(
        condition == "HasGuests"
        and absent == "AWS::NoValue"
        and start["Action"] == "ec2:StartInstances"
        and start["Resource"] == "InstanceArns",
        "unexpected controller template",
    )
    if guest_arn == "none":
        require(isolated(), "empty grant outside isolated controller")
    else:
        start["Resource"] = guest_arn.split(",")
        document["Statement"].append(start)
    return document


def verify_role(arn, name, expected, *, boundary=None):
    iam = connect("iam")
    role = arn.split("/")[-1]
    actual = iam.get_role(RoleName=role)["Role"]
    require(
        actual["Arn"] == arn
        and actual["AssumeRolePolicyDocument"]
        == {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "sts:AssumeRole",
                    "Principal": {"Service": "ec2.amazonaws.com"},
                }
            ],
        },
        "unexpected IAM trust",
    )
    if boundary:
        require(
            actual.get("PermissionsBoundary", {}).get("PermissionsBoundaryArn")
            == boundary,
            "unexpected guest role boundary",
        )
    inline = iam.list_role_policies(RoleName=role)
    attached = iam.list_attached_role_policies(RoleName=role)
    require(
        not inline["IsTruncated"]
        and inline["PolicyNames"] == [name]
        and not attached["IsTruncated"]
        and not attached["AttachedPolicies"],
        "unexpected IAM policy list",
    )
    policy = iam.get_role_policy(RoleName=role, PolicyName=name)
    require(
        policy["PolicyDocument"] == expected,
        "unexpected IAM permissions",
    )


def verify_offline(instance):
    agents = connect("ssm").describe_instance_information(
        Filters=[{"Key": "InstanceIds", "Values": [instance]}]
    )
    require(
        not agents.get("NextToken")
        and all(
            a["InstanceId"] == instance
            and a["PingStatus"] in ("ConnectionLost", "Inactive")
            for a in agents["InstanceInformationList"]
        ),
        "SSM disconnect not verified",
    )


def verify_controller(seats, gen, instance, stack_id=None):
    final, params, host = controller_state(seats, gen, instance, stack_id)
    require(
        params["Bootstrap"] == "closed" and params["OperatorDiagnostics"] == "disabled",
        "temporary grants still configured",
    )
    if enroll.TEAM:
        import team_infra

        expected_policy = team_infra.wake_policy(params["BucketName"])
    else:
        expected_policy = wake_policy(params["InstanceArns"])
    verify_role(
        outputs(final)["ControllerRoleArn"],
        "WakeApprovedWorkstations",
        expected_policy,
    )
    verify_offline(instance)
    print("Controller grants closed and SSM offline", instance, flush=True)
    return final, host


def finalize_controller(seat, gen, instance, stack_id=None):
    require(not enroll.TEAM, "team worker cannot edit the controller")
    seats = [] if isolated() and seat is None else [seat]
    st, _, _ = controller_state(seats, gen, instance, stack_id)
    close(st, Bootstrap="closed", OperatorDiagnostics="disabled")
    verify_controller(seats, gen, instance, st["StackId"])


def verify_protection(host):
    attr = ec2.describe_instance_attribute(
        InstanceId=host["InstanceId"], Attribute="disableApiTermination"
    )
    options = host["MetadataOptions"]
    require(
        attr["DisableApiTermination"]["Value"]
        and not host.get("PublicIpAddress")
        and options["HttpTokens"] == "required"
        and options["HttpPutResponseHopLimit"] == 1
        and options["InstanceMetadataTags"] == "disabled"
        and options["State"] == "applied",
        "check termination protection and instance metadata",
    )


def verify_disk_budget(host, throughput, volumes=None):
    root = host["RootDeviceName"]
    disks = {m["DeviceName"]: m["Ebs"]["VolumeId"] for m in host["BlockDeviceMappings"]}
    require(
        root != "/dev/sdf" and set(disks) == {root, "/dev/sdf"},
        "unexpected pilot disks",
    )
    expected = {disks[root]: (128, throughput), disks["/dev/sdf"]: (172, 125)}
    if volumes is None:
        volumes = ec2.describe_volumes(VolumeIds=list(expected))["Volumes"]
    require(
        len(volumes) == 2 and {v["VolumeId"] for v in volumes} == expected.keys(),
        "incomplete pilot disk inventory",
    )
    for v in volumes:
        require(
            v["VolumeType"] == "gp3"
            and v["Iops"] == 3000
            and (v["Size"], v["Throughput"]) == expected[v["VolumeId"]]
            and len(v["Attachments"]) == 1
            and v["Attachments"][0]["InstanceId"] == host["InstanceId"],
            "unexpected pilot disk charges",
        )


def verify_guest(seat):
    guest, params, host = check_generation(seat)
    out = outputs(guest)
    instance = out["InstanceId"]
    require(
        params["Enrollment"] == "closed" and instance == seat["Instance"],
        "unexpected guest or enrollment open",
    )
    require(
        guest["StackStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE"),
        "guest update rolled back",
    )
    verify_protection(host)
    require(host["HibernationOptions"]["Configured"], "hibernation off")
    root = host["RootDeviceName"]
    data = out.get("DataVolumeId")
    devices = {i["DeviceName"]: i["Ebs"] for i in host["BlockDeviceMappings"]}
    require(len(devices) == len(host["BlockDeviceMappings"]), "duplicate device")
    if data is None:
        require(set(devices) == {root} and devices[root]["DeleteOnTermination"] is False,
                "root must be the only disk and survive termination")
        expected = {devices[root]["VolumeId"]: 500}
    else:
        require(set(devices) == {root, "/dev/sdf"} and root != "/dev/sdf"
                and devices["/dev/sdf"]["VolumeId"] == data
                and devices["/dev/sdf"]["DeleteOnTermination"] is False,
                "unexpected data attachment")
        expected = {devices[root]["VolumeId"]: 128, data: 172}
    volumes = ec2.describe_volumes(VolumeIds=list(expected))["Volumes"]
    require(
        len(expected) == len(volumes) == len(devices)
        and {d["VolumeId"] for d in volumes} == expected.keys(),
        "incomplete disk inventory",
    )
    if data is None:
        (disk,) = volumes
        require(disk["VolumeType"] == "gp3" and disk["Iops"] == 3000
                and disk["Throughput"] == int(params["RootThroughput"])
                and disk["Attachments"][0].get("DeleteOnTermination") is False,
                "unexpected root disk configuration")
    elif isolated() or enroll.TEAM:
        verify_disk_budget(host, 125, volumes)
    for disk in volumes:
        (link,) = disk["Attachments"]
        require(
            disk["Encrypted"]
            and disk["Size"] == expected[disk["VolumeId"]]
            and link["InstanceId"] == instance
            and link["State"] == "attached",
            "unprotected disk",
        )
    policy = cf.get_stack_policy(StackName=guest["StackId"])
    require(
        json.loads(policy["StackPolicyBody"])
        == json.loads((AWS / "immutable.json").read_bytes()),
        "guest stack policy drift",
    )
    boundary = None
    if enroll.TEAM:
        import team_templates as templates

        boundary = templates.guest_boundary_arn(seat["Slot"])
        path = f"/miso-workstations/team/{seat['Slot']}-g1/"
        require(
            out["GuestRoleArn"].startswith(f"arn:aws:iam::{ACCOUNT}:role{path}")
            and host["IamInstanceProfile"]["Arn"].startswith(
                f"arn:aws:iam::{ACCOUNT}:instance-profile{path}"
            ),
            "unexpected guest IAM path",
        )
    verify_profile(host, out["GuestRoleArn"])
    arn = f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/{instance}"
    verify_role(
        out["GuestRoleArn"],
        "SelfStop",
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "ec2:StopInstances",
                    "Resource": arn,
                    "Condition": {
                        "ArnEquals": {"ec2:SourceInstanceARN": arn},
                        "StringEquals": {
                            "aws:ResourceTag/MisoWorkstation": "managed",
                            **{
                                "aws:ResourceTag/Miso" + k: seat[k]
                                for k in ("Owner", "Slot", "Generation")
                            },
                        },
                    },
                }
            ],
        },
        boundary=boundary,
    )
    verify_offline(instance)
    print("Verified self-stop only and SSM offline", instance, flush=True)


def audit_controller(directory, gen, instance):
    # No enrollment or cleanup actions. A stale plan must never repair itself.
    import enroll

    cfg = enroll.read_object(directory / "config_json")
    enroll.validate_inventory(
        cfg,
        (directory / "guest_ca_pem").read_bytes(),
        (directory / "InstanceArns").read_text(encoding="ascii").removesuffix("\n"),
    )
    st, host = verify_controller(cfg["Seats"], gen, instance)
    require(
        st["StackStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE"),
        "controller update rolled back",
    )
    verify_protection(host)
    for seat in cfg["Seats"]:
        verify_guest(seat)


def install_controller(stack_id, seat, gen, sha, diagnostics):
    try:
        print("Creating", CONTROLLER, flush=True)
        st = wait(stack_id, "CREATE")
        instance = outputs(st)["InstanceId"]
        print(CONTROLLER, instance, flush=True)
        check_console(instance, "MISO_CONTROLLER_INSTALLED " + sha)
        close(st, Bootstrap="closed")
    except (Exception, KeyboardInterrupt):
        # An interrupted local wait does not cancel CloudFormation. Only
        # reconcile the exact stack we just created, after its update settles.
        try:
            current = stack(stack_id)
            if current["StackStatus"] == "CREATE_IN_PROGRESS":
                current = wait(stack_id, "CREATE")
            if current["StackStatus"].startswith("UPDATE_"):
                current = wait(stack_id, "UPDATE", settling=True)
            if not current.get("Outputs") or not outputs(current).get("InstanceId"):
                raise RuntimeError(
                    f"{stack_id} {current['StackStatus']} lacks controller outputs"
                )
            finalize_controller(seat, gen, outputs(current)["InstanceId"], stack_id)
        except (Exception, KeyboardInterrupt) as error:
            raise RuntimeError(
                "Controller cleanup unconfirmed. Verify stack identity and retry finalize-controller."
            ) from error
        raise
    if diagnostics:
        print(
            "Temporary diagnostics active. Mask the agent out of band, then run finalize-controller.",
            flush=True,
        )
    else:
        finalize_controller(seat, gen, instance, stack_id)


def launch_controller(
    directory,
    seat,
    archive,
    base_image,
    tailnet,
    gen,
    diagnostics=False,
    *,
    otlp_key=None,
):
    require(not enroll.TEAM, "team worker cannot launch a controller")
    if isolated():
        require(
            seat is None and gen == "misoc1" and enroll.FIRST_SEAT,
            "expected isolated controller",
        )
        body = enroll.read_object(directory / "relay.json")
        cfg = json.loads(base64.b64decode(body["config_json"], validate=True))
        enroll.validate_config(cfg)
        require(
            "Enrollment" in cfg
            and cfg["Tailnet"] == tailnet
            and body["guest_ca_pem"] == "",
            "unexpected isolated controller configuration",
        )
        controller_image(base_image)
        if otlp_key is not None:
            require(
                isinstance(otlp_key, str)
                and 24 <= len(otlp_key) <= 2048
                and otlp_key.isascii()
                and otlp_key.isprintable()
                and " " not in otlp_key,
                "invalid telemetry key",
            )
            telemetry = {
                "endpoint": "https://ingestion.eu.bronto.io/v1/logs",
                "headers": {
                    "x-bronto-api-key": otlp_key,
                    "x-bronto-dataset": "miso-dev-workstations",
                    "x-bronto-collection": "pilot",
                },
                "root_throughput_mib_s": {"miso01": 125},
                "storage_gib": {"miso01": 500},
            }
            body["otlp_json"] = enroll.encode(json.dumps(telemetry).encode())
        arns = "none"
    else:
        current, params, _ = check_generation(seat)
        require(params["Enrollment"] == "closed", "enrollment open")
        controller_image(base_image)
        seat["Instance"] = outputs(current)["InstanceId"]
        body = json.loads((directory / "relay.json").read_bytes())
        cfg = {"Tailnet": tailnet, "ControllerIP": PREFIX + ".36", "Seats": [seat]}
        body["config_json"] = base64.b64encode(json.dumps(cfg).encode()).decode()
        arns = f"arn:aws:ec2:{REGION}:{ACCOUNT}:instance/{seat['Instance']}"
    bucket = outputs(stack(FOUNDATION))["BucketName"]
    blob = archive.read_bytes()
    sha = hashlib.sha256(blob).hexdigest()
    connect("s3").put_object(
        Bucket=bucket,
        Key=f"controller/{sha}.tar.gz",
        Body=blob,
        ExpectedBucketOwner=ACCOUNT,
        ServerSideEncryption="AES256",
    )
    params = {
        "ImageId": base_image,
        "Generation": gen,
        "BucketName": bucket,
        "ControllerSHA256": sha,
        "Bootstrap": "open",
        "InstallOperatorAgent": "enabled" if diagnostics else "disabled",
        "OperatorDiagnostics": "enabled" if diagnostics else "disabled",
        "InstanceArns": arns,
    }
    if isolated():
        params["PerimeterStack"] = PERIMETER
    stack_id = create(
        CONTROLLER,
        "controller",
        params,
        {"MisoSlot": "controller", "MisoGeneration": gen},
        body,
    )
    install_controller(stack_id, seat, gen, sha, diagnostics)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    cmd = parser.add_subparsers(dest="action", required=True)
    guest = cmd.add_parser("guest")
    guest.add_argument("--tested-image", required=True)
    guest.add_argument("--throughput", choices=[125, 250, 500], type=int, default=125)
    cmd.add_parser("admit")
    relay = cmd.add_parser("controller")
    relay.add_argument("--bundle", required=True, type=Path)
    relay.add_argument("--base", required=True)
    relay.add_argument("--generation", required=True)
    relay.add_argument("--tailnet", required=True)
    relay.add_argument(
        "--operator-diagnostics",
        action="store_true",
        help="allow temporary controller Run Command for registration",
    )
    finish = cmd.add_parser("finalize-controller")
    finish.add_argument("--generation", required=True)
    finish.add_argument("--instance-id", required=True)
    audit = cmd.add_parser("audit-controller")
    audit.add_argument("--generation", required=True)
    audit.add_argument("--instance-id", required=True)
    cmd.add_parser("audit-guest").add_argument("--instance-id", required=True)
    args = parser.parse_args()
    require(connect("sts").get_caller_identity()["Account"] == ACCOUNT, "wrong account")
    cf, ec2 = connect("cloudformation"), connect("ec2")
    if args.action == "audit-controller":
        audit_controller(args.directory, args.generation, args.instance_id)
        raise SystemExit(0)
    if args.action == "audit-guest":
        seat = enroll.read_object(args.directory / "seat.json")
        require(
            seat.get("Instance", args.instance_id) == args.instance_id, "guest mismatch"
        )
        seat["Instance"] = args.instance_id
        enroll.validate_owner(seat, enrolled=True)
        verify_guest(seat)
        raise SystemExit(0)
    sm = connect("secretsmanager")
    seat = json.loads((args.directory / "seat.json").read_bytes())
    if args.action == "guest":
        deploy_guest(args.directory, seat, args.tested_image, args.throughput)
        admit(seat)
    elif args.action == "admit":
        admit(seat)
    elif args.action == "controller":
        launch_controller(
            args.directory,
            seat,
            args.bundle,
            args.base,
            args.tailnet,
            args.generation,
            args.operator_diagnostics,
        )
    elif args.action == "finalize-controller":
        finalize_controller(seat, args.generation, args.instance_id)
