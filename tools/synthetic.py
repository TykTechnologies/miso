"""Guarded validation of the disposable workstations only."""

import time

import boto3
from botocore.config import Config

REGION = "us-east-2"


def memory_targets(stack, cycles, services):
    """A one-cycle guest trial must stay under the 50% sleep guard."""
    if stack == "trial" and cycles == 1 and not services:
        return [35]
    levels = (5, 35, 80) if services else (80, 35, 5)
    return [levels[i * len(levels) // cycles] for i in range(cycles)]


def service(name, attempts=4):
    return boto3.client(
        name,
        region_name=REGION,
        config=Config(
            retries={"total_max_attempts": attempts},
            connect_timeout=5,
            read_timeout=15,
        ),
    )


class Synthetic:
    def __init__(self, slot="benchmark", stack_name=None):
        if slot not in {"builder", "benchmark"}:
            raise ValueError(slot)
        if service("sts").get_caller_identity()["Account"] != "123456789012":
            raise ValueError("wrong account")
        self.ec2 = service("ec2")
        self.ssm = service("ssm")
        self.slot = slot
        stack_name = stack_name or slot
        if stack_name not in (
            "benchmark",
            "speed",
            "builder",
            "candidate",
            "release",
            "trial",
        ):
            raise ValueError(stack_name)
        stack = service("cloudformation").describe_stacks(
            StackName="miso-workstations-" + stack_name
        )["Stacks"][0]
        self.id = next(
            o["OutputValue"] for o in stack["Outputs"] if o["OutputKey"] == "InstanceId"
        )
        self.describe()

    def describe(self):
        result = self.ec2.describe_instances(InstanceIds=[self.id])["Reservations"][0][
            "Instances"
        ][0]
        tags = {t["Key"]: t["Value"] for t in result["Tags"]}
        expected = {
            "Project": "miso-workstations",
            "MisoWorkstation": "synthetic",
            "MisoSlot": self.slot,
            "MisoOwner": "validation-only",
        }
        if not expected.items() <= tags.items() or "PublicIpAddress" in result:
            raise RuntimeError("invalid target")
        return result

    def run(self, command, timeout=120):
        cid = self.ssm.send_command(
            InstanceIds=[self.id],
            DocumentName="AWS-RunShellScript",
            TimeoutSeconds=max(30, timeout),
            Parameters={
                "commands": ["set -eu\n" + command],
                "executionTimeout": [str(max(30, timeout))],
            },
        )["Command"]["CommandId"]
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            time.sleep(1)
            try:
                resp = self.ssm.get_command_invocation(
                    CommandId=cid, InstanceId=self.id
                )
            except self.ssm.exceptions.InvocationDoesNotExist:
                continue
            if resp["Status"] == "Success":
                return resp["StandardOutputContent"].strip()
            if resp["Status"] not in ("Pending", "InProgress", "Delayed"):
                raise RuntimeError(
                    (resp["Status"], resp["StandardErrorContent"][-700:])
                )
        raise TimeoutError(cid)
