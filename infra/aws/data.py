"""Snapshot or verify one retained personal workstation disk. No restore or deletion permissions needed."""

import argparse
import json
import re

ACCOUNT = "123456789012"
REGION = "us-east-2"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def tagged(obj, **expected):
    actual = {t["Key"]: t["Value"] for t in obj["Tags"]}
    require(expected.items() <= actual.items(), "identity or project tag mismatch")


def source(stack):
    require(
        stack["StackStatus"] in {"CREATE_COMPLETE", "UPDATE_COMPLETE"}
        and stack.get("EnableTerminationProtection"),
        "source stack must be protected and complete",
    )
    tagged(stack, Project="miso-workstations")
    params = {p["ParameterKey"]: p["ParameterValue"] for p in stack["Parameters"]}
    require(params["Enrollment"] == "closed", "enrollment is still open")
    out = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}
    tags = {"Miso" + key: params[key] for key in ("Slot", "Owner", "Generation")}
    return out["InstanceId"], out.get("DataVolumeId"), dict(tags, Project="miso-workstations")


def identify(ec2, stack):
    instance, volume, tags = source(stack)
    (reservation,) = ec2.describe_instances(InstanceIds=[instance])["Reservations"]
    (node,) = reservation["Instances"]
    tagged(node, **tags, MisoWorkstation="managed")
    if volume is not None:
        return instance, volume, tags, node, False
    (root,) = node["BlockDeviceMappings"]
    require(node["InstanceId"] == instance and root["DeviceName"] == node["RootDeviceName"]
            and root["Ebs"]["DeleteOnTermination"] is False, "expected one retained root")
    return instance, root["Ebs"]["VolumeId"], tags, node, True


def snapshot(ec2, stack, confirm_volume):
    instance, volume, tags, node, root = identify(ec2, stack)
    require(confirm_volume == volume, "confirm the attached source volume")
    require(node["State"]["Name"] == "stopped", "quiesce the application and stop the workstation first")
    (disk,) = ec2.describe_volumes(VolumeIds=[volume])["Volumes"]
    tagged(disk, **tags, MisoWorkstation="managed" if root else "durable-data")
    require(disk["Encrypted"] and disk["Size"] == (500 if root else 172), "unexpected source volume")
    (device,) = disk["Attachments"]
    require(
        device["InstanceId"] == instance
        and device["Device"] == (node["RootDeviceName"] if root else "/dev/sdf")
        and device["State"] == "attached"
        and not device["DeleteOnTermination"],
        "unexpected volume attachment",
    )
    label = dict(tags, MisoWorkstation="root-backup" if root else "backup", MisoSourceVolume=volume)
    return ec2.create_snapshot(
        VolumeId=volume,
        Description="Miso private system and data" if root else "Miso workstation data only",
        TagSpecifications=[
            {"ResourceType": "snapshot", "Tags": [{"Key": k, "Value": v} for k, v in label.items()]}
        ],
    )["SnapshotId"]


def check(ec2, stack, snapshot_id):
    _, volume, tags, _, root = identify(ec2, stack)
    require(re.fullmatch("snap-[a-f0-9]{17}", snapshot_id), "invalid snapshot id")
    (snap,) = ec2.describe_snapshots(OwnerIds=[ACCOUNT], SnapshotIds=[snapshot_id])["Snapshots"]
    tagged(snap, **tags, MisoWorkstation="root-backup" if root else "backup", MisoSourceVolume=volume)
    require(
        snap["State"] == "completed"
        and snap["OwnerId"] == ACCOUNT
        and snap["Encrypted"]
        and snap["VolumeId"] == volume
        and snap["VolumeSize"] == (500 if root else 172),
        "unverified snapshot",
    )
    acl = ec2.describe_snapshot_attribute(SnapshotId=snapshot_id, Attribute="createVolumePermission")
    require(acl["CreateVolumePermissions"] == [], "snapshot is shared")
    return {
        ("RootSnapshot" if root else "RestoreSnapshot"): snapshot_id,
        "Slot": tags["MisoSlot"],
        "Owner": tags["MisoOwner"],
        "SourceGeneration": tags["MisoGeneration"],
    }


def main():
    import boto3
    from botocore.config import Config

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stack", required=True, help="Source human workstation stack")
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("snapshot").add_argument("--confirm-volume", required=True)
    modes.add_parser("check").add_argument("--snapshot-id", required=True)
    args = parser.parse_args()
    require(re.fullmatch("miso-workstations-[a-zA-Z0-9-]+", args.stack), "unexpected stack name")
    config = Config(region_name=REGION, retries={"total_max_attempts": 1}, ignore_configured_endpoint_urls=True)
    require(boto3.client("sts", config=config).get_caller_identity()["Account"] == ACCOUNT, "wrong account")
    (stack,) = boto3.client("cloudformation", config=config).describe_stacks(StackName=args.stack)["Stacks"]
    ec2 = boto3.client("ec2", config=config)
    result = (
        {"SnapshotId": snapshot(ec2, stack, args.confirm_volume)}
        if args.mode == "snapshot"
        else check(ec2, stack, args.snapshot_id)
    )
    print(json.dumps(result))


if __name__ == "__main__":
    main()
