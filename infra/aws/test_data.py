"""Offline checks. Never construct a cloud client during unit tests."""

import unittest
from unittest.mock import Mock

import data

VOLUME = "vol-0123456789abcdef0"
SNAPSHOT = "snap-0123456789abcdef0"
INSTANCE = "i-0123456789abcdef0"


def tags(kind):
    return [
        {"Key": k, "Value": v}
        for k, v in {
            "MisoSlot": "slot1",
            "MisoOwner": "user1",
            "MisoGeneration": "g1",
            "MisoWorkstation": kind,
            "Project": "miso-workstations",
        }.items()
    ]


class Backup(unittest.TestCase):
    def setUp(self):
        self.stack = {
            "StackStatus": "UPDATE_COMPLETE",
            "EnableTerminationProtection": True,
            "Tags": [{"Key": "Project", "Value": "miso-workstations"}],
            "Parameters": [
                {"ParameterKey": k, "ParameterValue": v}
                for k, v in {"Enrollment": "closed", "Slot": "slot1", "Owner": "user1", "Generation": "g1"}.items()
            ],
            "Outputs": [
                {"OutputKey": "InstanceId", "OutputValue": INSTANCE},
                {"OutputKey": "DataVolumeId", "OutputValue": VOLUME},
            ],
        }
        self.ec2 = e = Mock()
        self.node = {"State": {"Name": "stopped"}, "Tags": tags("managed")}
        e.describe_instances.return_value = {"Reservations": [{"Instances": [self.node]}]}
        self.device = {
            "InstanceId": INSTANCE,
            "State": "attached",
            "DeleteOnTermination": False,
            "Device": "/dev/sdf",
        }
        self.disk = {"Encrypted": True, "Size": 172, "Tags": tags("durable-data"), "Attachments": [self.device]}
        e.describe_volumes.return_value = {"Volumes": [self.disk]}
        e.create_snapshot.return_value = {"SnapshotId": SNAPSHOT}
        self.backup = {
            "State": "completed",
            "OwnerId": data.ACCOUNT,
            "Encrypted": True,
            "VolumeSize": 172,
            "VolumeId": VOLUME,
            "Tags": tags("backup") + [{"Key": "MisoSourceVolume", "Value": VOLUME}],
        }
        e.describe_snapshots.return_value = {"Snapshots": [self.backup]}
        e.describe_snapshot_attribute.return_value = {"CreateVolumePermissions": []}

    def test_same_owner_roundtrip(self):
        self.assertEqual(data.snapshot(self.ec2, self.stack, VOLUME), SNAPSHOT)
        args = self.ec2.create_snapshot.call_args.kwargs
        self.assertEqual(args["VolumeId"], VOLUME)
        self.assertCountEqual(args["TagSpecifications"][0]["Tags"], self.backup["Tags"])
        self.assertEqual(
            data.check(self.ec2, self.stack, SNAPSHOT),
            {"Slot": "slot1", "Owner": "user1", "SourceGeneration": "g1", "RestoreSnapshot": SNAPSHOT},
        )

    def test_single_root_backup_is_never_a_data_restore(self):
        self.stack["Outputs"].pop()
        mapping = {"DeviceName": "/dev/xvda", "Ebs": {"VolumeId": VOLUME, "DeleteOnTermination": False}}
        self.node.update(InstanceId=INSTANCE, RootDeviceName="/dev/xvda", BlockDeviceMappings=[mapping])
        self.device.update(Device="/dev/xvda")
        self.disk.update(Size=500, Tags=tags("managed"))
        with self.assertRaises(ValueError):
            data.snapshot(self.ec2, self.stack, "wrong")
        mapping["Ebs"]["DeleteOnTermination"] = True
        with self.assertRaises(ValueError):
            data.snapshot(self.ec2, self.stack, VOLUME)
        mapping["Ebs"]["DeleteOnTermination"] = False
        self.ec2.create_snapshot.assert_not_called()
        self.assertEqual(data.snapshot(self.ec2, self.stack, VOLUME), SNAPSHOT)
        self.backup.update(VolumeSize=500, Tags=self.ec2.create_snapshot.call_args.kwargs["TagSpecifications"][0]["Tags"])
        verified = data.check(self.ec2, self.stack, SNAPSHOT)
        self.assertEqual(verified["RootSnapshot"], SNAPSHOT)
        self.assertNotIn("RestoreSnapshot", verified)
        self.ec2.describe_snapshot_attribute.return_value["CreateVolumePermissions"] = [{"Group": "all"}]
        with self.assertRaises(ValueError):
            data.check(self.ec2, self.stack, SNAPSHOT)

    def test_refuse_unsafe_copy(self):
        for obj, key, bad in [
            (self.node["State"], "Name", "running"),
            (self.disk, "Encrypted", False),
            (self.device, "Device", "/dev/xvda"),
            (self.device, "InstanceId", "other"),
            (self.disk["Tags"][1], "Value", "someone-else"),
            (self.stack["Parameters"][0], "ParameterValue", "open"),
            (self.stack, "EnableTerminationProtection", False),
        ]:
            with self.subTest(key=key):
                old, obj[key] = obj[key], bad
                with self.assertRaises(ValueError):
                    data.snapshot(self.ec2, self.stack, VOLUME)
                obj[key] = old
        with self.assertRaises(ValueError):
            data.snapshot(self.ec2, self.stack, "other-volume")
        self.ec2.create_snapshot.assert_not_called()

    def test_refuse_invalid_backup(self):
        for obj, key, bad in [
            (self.backup, "OwnerId", "other"),
            (self.backup, "State", "pending"),
            (self.backup, "Encrypted", False),
            (self.backup, "VolumeId", "other"),
            (self.backup["Tags"][2], "Value", "g2"),
            (self.backup["Tags"][1], "Value", "someone-else"),
            (self.ec2.describe_snapshot_attribute.return_value, "CreateVolumePermissions", [{"Group": "all"}]),
        ]:
            with self.subTest(key=key):
                old, obj[key] = obj[key], bad
                with self.assertRaises(ValueError):
                    data.check(self.ec2, self.stack, SNAPSHOT)
                obj[key] = old


if __name__ == "__main__":
    unittest.main()
