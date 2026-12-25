"""Real first boot checks on the isolated, unassigned AMI trial."""

import hashlib
import sys
import tempfile
import time
from pathlib import Path

from synthetic import Synthetic

root = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(root / "image"))
from pipeline import payload


def qualification_command():
    with tempfile.TemporaryDirectory() as scratch:
        digest = payload(Path(scratch) / "inputs.tar")
        installed = {
            Path(scratch) / "miso-guest": "/usr/local/bin/miso-guest",
            root / "image/verify.sh": "/usr/local/bin/miso-verify",
            root / "image/first-boot.sh": "/usr/local/sbin/miso-first-boot",
            root
            / "packaging/guest/00-miso-guest.conf": "/etc/ssh/sshd_config.d/00-miso-guest.conf",
        }
        for script in (root / "image/site").glob("*.sh"):
            if script.name != "install.sh":
                installed[script] = "/usr/local/bin/miso-" + script.stem
        checksums = "\n".join(
            f"{hashlib.sha256(source.read_bytes()).hexdigest()}  {target}"
            for source, target in installed.items()
        )
    script = Path(__file__).with_name("trial-boot.sh").read_text()
    return f"""test "$(cat /opt/miso/build.sha256)" = {digest}
sha256sum --check <<'SHA'
{checksums}
SHA
bash -s <<'TRIAL'
{script}
TRIAL
"""


def check_host(host, expected):
    if (
        host["ImageId"] != expected
        or not host.get("HibernationOptions", {}).get("Configured")
        or host["State"]["Name"] != "running"
        or len(host["NetworkInterfaces"]) != 1
        or host["MetadataOptions"]["HttpTokens"] != "required"
        or host.get("KeyName")
        or host.get("PublicIpAddress")
    ):
        raise ValueError("trial instance mismatch")
    nic = host["NetworkInterfaces"][0]
    if (
        nic.get("Association")
        or nic.get("Ipv6Addresses")
        or any(ip.get("Association") for ip in nic["PrivateIpAddresses"])
    ):
        raise ValueError("trial network mismatch")


def main(expected):
    b = Synthetic(stack_name="trial")
    check_host(b.describe(), expected)
    command = qualification_command()
    for _ in range(90):
        agents = b.ssm.describe_instance_information(
            Filters=[{"Key": "InstanceIds", "Values": [b.id]}]
        )["InstanceInformationList"]
        if any(agent["PingStatus"] == "Online" for agent in agents):
            break
        time.sleep(8)
    else:
        raise TimeoutError("trial SSM unavailable")
    check_host(b.describe(), expected)
    result = b.run(command, 720)
    if "MISO_TRIAL_VERIFIED" not in result.splitlines():
        raise RuntimeError("trial did not report success")
    print(result)


if __name__ == "__main__":
    main(sys.argv[1])
