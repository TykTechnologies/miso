#!/usr/bin/env python3
"""Build and seal an x86 AL2023 candidate using a disposable SSM host. No implicit promotion."""
import argparse
import base64
import hashlib
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
ACCOUNT = "123456789012"
REGION = "us-east-2"
LAYOUT = "root-500-v1"
FILES = ("assets.sha256", "images.lock", "build.sh", "seal.sh", "toolchain.sh",
         "first-boot.sh", "enroll.py", "miso-admit.service", "verify.sh",
         "browser.cjs")
GUEST = ("install.sh", "00-miso-guest.conf", "miso-guest.service", "miso-guest-sleep")


def payload(path, binary=None):
    if binary is None:
        binary = path.parent / "miso-guest"
        subprocess.run(["go", "build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w",
                    "-o", str(binary), "./cmd/miso"], cwd=ROOT, check=True,
                   env={**os.environ, "GOOS": "linux", "GOARCH": "amd64", "CGO_ENABLED": "0"})
    files = {n: ROOT / "image" / n for n in FILES}
    files.update({"guest/" + n: ROOT / "packaging" / "guest" / n for n in GUEST})
    files["miso-guest"] = binary
    # An operator may supply site-specific developer tools. Include them in
    # the reviewed payload digest, never an entire local directory.
    site = ROOT / "image/site"
    if site.exists():
        if site.is_symlink() or not (site / "install.sh").is_file():
            raise ValueError("expected image/site/install.sh")
        for source in sorted(site.iterdir()):
            if not re.fullmatch(r"[a-z0-9-]+[.]sh", source.name):
                raise ValueError("unexpected site file")
            files["site/" + source.name] = source
    with tarfile.open(path, "w") as tar:
        for name, source in sorted(files.items()):
            if not source.is_file() or source.is_symlink():
                raise ValueError(f"missing or unsafe input {name}")
            data = source.read_bytes()
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mode = 0o755 if name.endswith((".sh", ".py", "miso-guest", "miso-guest-sleep")) else 0o644
            tar.addfile(info, io.BytesIO(data))
    return hashlib.sha256(path.read_bytes()).hexdigest()


def aws(*args):
    cmd = ["aws", "--region", REGION, "--output", "json", "--no-cli-pager", *args]
    r = subprocess.run(cmd, text=True, capture_output=True, timeout=120)
    if r.returncode:
        raise RuntimeError(f"{args[0]} {args[1]}: {r.stderr[-500:].strip()}")
    return json.loads(r.stdout or "{}")


def validate_host(host, instance):
    tags = {t["Key"]: t["Value"] for t in host["Tags"]}
    if not (host["InstanceId"] == instance and host["State"]["Name"] == "running"
            and tags.get("MisoWorkstation") == "synthetic" and tags.get("MisoSlot") == "builder"
            and tags.get("MisoOwner") == "validation-only" and not host.get("PublicIpAddress")
            and host["MetadataOptions"]["HttpTokens"] == "required"
            and host["InstanceInitiatedShutdownBehavior"] == "stop"
            and host.get("HibernationOptions", {}).get("Configured") is False
            and len(host["BlockDeviceMappings"]) == 1 and host["Architecture"] == "x86_64"
            and host["BlockDeviceMappings"][0].get("DeviceName") == host.get("RootDeviceName") == "/dev/xvda"):
        raise ValueError("refusing non-disposable, unpinned, public or non-IMDSv2 host")


def validate_root(volume):
    if (volume.get("Encrypted") is not True or volume.get("Size") != 500
            or volume.get("VolumeType") != "gp3"):
        raise ValueError("expected an encrypted 500 GiB gp3 builder root")


def validate_candidate(info, ami, digest):
    tags = {item["Key"]: item["Value"] for item in info.get("Tags", [])}
    disks = info.get("BlockDeviceMappings", [])
    if (info.get("ImageId") != ami or info.get("Public") is not False
            or tags.get("MisoDiskLayout") != LAYOUT or tags.get("MisoBuildSha256") != digest
            or info.get("RootDeviceName") != "/dev/xvda" or len(disks) != 1
            or disks[0].get("DeviceName") != "/dev/xvda"):
        raise ValueError("unexpected candidate image or disk layout")
    root = disks[0].get("Ebs", {})
    if (root.get("VolumeSize") != 500 or root.get("Encrypted") is not True
            or root.get("VolumeType") != "gp3" or not root.get("SnapshotId")):
        raise ValueError("invalid candidate root snapshot")


def command(instance, script, deadline=3600):
    params = {"commands": ["set -eu\n" + script], "executionTimeout": [str(deadline)]}
    cid = aws("ssm", "send-command", "--instance-ids", instance, "--document-name",
              "AWS-RunShellScript", "--parameters", json.dumps(params))["Command"]["CommandId"]
    print(f"SSM command {cid}", flush=True)
    end = time.monotonic() + deadline + 90
    while time.monotonic() < end:
        time.sleep(8)
        try:
            item = aws("ssm", "get-command-invocation", "--command-id", cid, "--instance-id", instance)
        except RuntimeError as err:
            if "InvocationDoesNotExist" in str(err):
                continue
            raise
        if item["Status"] in ("Pending", "InProgress", "Delayed"):
            continue
        if item["Status"] != "Success":
            raise RuntimeError(f"builder failed: {item['Status']}, inspect SSM command {cid}")
        return
    raise TimeoutError(f"check SSM command {cid} before retrying")


def sealed(instance, digest):
    out = aws("ec2", "get-console-output", "--instance-id", instance, "--latest").get("Output") or ""
    marker = "MISO_IMAGE_SEALED " + digest
    if marker in out.splitlines():
        return True
    try:
        return marker.encode() in base64.b64decode(out, validate=True).splitlines()
    except ValueError:
        return False


def wait_for_seal(instance, digest, launch, root):
    # EC2 can return an older console buffer once a builder stops. Remember
    # an exact seal only during this invocation and for the same boot and disk.
    seen = False
    for _ in range(90):
        time.sleep(8)
        host = aws("ec2", "describe-instances", "--instance-ids", instance)["Reservations"][0]["Instances"][0]
        state = host["State"]["Name"]
        disks = host["BlockDeviceMappings"]
        if (host["InstanceId"] != instance or host["LaunchTime"] != launch or
                len(disks) != 1 or disks[0]["Ebs"]["VolumeId"] != root or
                state not in ("running", "stopping", "stopped")):
            raise ValueError("builder changed during sealing")
        if state == "stopped" and host.get("StateReason", {}).get("Code") != "Client.InstanceInitiatedShutdown":
            raise ValueError("builder did not shut itself down")
        seen = seen or sealed(instance, digest)
        if seen and state == "stopped":
            return
    raise TimeoutError("no verified shutdown and sealing marker, refusing to snapshot")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--binary", type=Path, help="use the reviewed Linux executable from miso org build")
    p.add_argument("--instance", help="dedicated running builder instance")
    p.add_argument("--bucket", help="foundation stack artifact bucket")
    p.add_argument("--version", help="unique reviewed image version")
    p.add_argument("--check", action="store_true", help="build and hash deployment payload offline")
    args = p.parse_args()
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "payload.tar"
        digest = payload(path, args.binary)
        print("payload_sha256=" + digest, flush=True)
        if args.check:
            return
        if not (re.fullmatch(r"i-[0-9a-f]{17}", args.instance or "")
                and re.fullmatch(r"[a-z0-9-]{3,63}", args.bucket or "")
                and re.fullmatch(r"[a-zA-Z0-9.-]{1,40}", args.version or "")):
            p.error("--instance, --bucket and --version are required")
        if aws("sts", "get-caller-identity")["Account"] != ACCOUNT:
            raise ValueError("wrong account")
        instance = args.instance
        host = aws("ec2", "describe-instances", "--instance-ids", instance)["Reservations"][0]["Instances"][0]
        host["InstanceInitiatedShutdownBehavior"] = aws(
            "ec2", "describe-instance-attribute", "--instance-id", instance,
            "--attribute", "instanceInitiatedShutdownBehavior")["InstanceInitiatedShutdownBehavior"]["Value"]
        validate_host(host, instance)
        root = host["BlockDeviceMappings"][0]["Ebs"]["VolumeId"]
        validate_root(aws("ec2", "describe-volumes", "--volume-ids", root)["Volumes"][0])
        name = f"miso-dev-{args.version}-{digest[:12]}"
        if aws("ec2", "describe-images", "--owners", "self", "--filters",
               "Name=name,Values=" + name)["Images"]:
            raise ValueError("this image already exists")
        if sealed(instance, digest):
            raise ValueError("builder already contains a matching seal")
        key = "inputs/" + digest + ".tar"
        aws("s3api", "put-object", "--bucket", args.bucket, "--key", key, "--body", str(path),
            "--expected-bucket-owner", ACCOUNT, "--server-side-encryption", "AES256")
        try:
            command(instance, f"""umask 022
cloud-init status --wait >/dev/null
mkdir -m 700 /var/tmp/miso-bake
cd /var/tmp/miso-bake
aws --region {REGION} s3api get-object --bucket {args.bucket} --key {key} --expected-bucket-owner {ACCOUNT} payload.tar >/dev/null
echo '{digest}  payload.tar' | sha256sum -c -
tar -xf payload.tar
bash build.sh {digest}
systemd-run --on-active=40s --unit=miso-seal /bin/bash /var/tmp/miso-bake/seal.sh {digest}""")
        finally:
            aws("s3api", "delete-object", "--bucket", args.bucket, "--key", key, "--expected-bucket-owner", ACCOUNT)
        wait_for_seal(instance, digest, host["LaunchTime"], root)
        tags = [{"Key": k, "Value": v} for k, v in {
            "MisoWorkstation": "image", "MisoImageState": "candidate", "Name": name,
            "MisoBuildSha256": digest, "MisoBaseAMI": host["ImageId"], "MisoDiskLayout": LAYOUT,
        }.items()]
        specs = [{"ResourceType": t, "Tags": tags} for t in ("image", "snapshot")]
        ami = aws("ec2", "create-image", "--instance-id", instance, "--name", name,
                  "--tag-specifications", json.dumps(specs))["ImageId"]
        print("candidate=" + ami, flush=True)
        for _ in range(120):
            time.sleep(15)
            info = aws("ec2", "describe-images", "--owners", "self", "--image-ids", ami)["Images"][0]
            if info["State"] == "available" and not info["Public"]:
                validate_candidate(info, ami, digest)
                print(f"Private candidate {ami}. Validate on a synthetic node before promotion.")
                return
            if info["State"] not in ("pending", "transient"):
                raise ValueError("unexpected state or public image")
        raise TimeoutError(f"check status of candidate {ami}")


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, ValueError, TimeoutError) as exc:
        sys.exit(str(exc))
