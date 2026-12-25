#!/usr/bin/python3
"""Copy controller reservations to S3 and publish matching team receipts locally."""

import hashlib
import json
import os
import re
import ssl
import stat
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path("/var/lib/miso-enrollment")
PREFIX = "team/shared/v1/"
ACCOUNT = "123456789012"
LIMIT = 16384
SLOTS = {f"miso{n:02d}": f"10.90.41.{132 + n}" for n in range(2, 22)}


def check(condition):
    if not condition:
        raise ValueError("invalid exchange record")


def read(path):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(fd)
        check(stat.S_ISREG(st.st_mode) and not st.st_mode & 0o037 and st.st_nlink == 1)
        body = f.read(LIMIT + 1)
        check(0 < len(body) <= LIMIT)
        return body


def unique(pairs):
    obj = dict(pairs)
    check(len(obj) == len(pairs))
    return obj


def install(path, body):
    # Link publishes atomically and cannot replace an existing receipt.
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(body)
            f.flush()
            os.fchmod(f.fileno(), 0o640)
            os.fsync(f.fileno())
            os.link(tmp, path)
            tmp.unlink()
            fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)
        finally:
            tmp.unlink(missing_ok=True)


def transfer(bucket, key, body=None):
    check(re.fullmatch(r"[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket))
    folder, _, name = key.partition("/")
    slot, _, suffix = name.partition(".")
    check(
        slot in SLOTS
        and (
            (folder == "requests" and suffix in ("json", "lease"))
            or (folder == "ready" and suffix == "json" and body is None)
        )
    )
    op = "get-object" if body is None else "put-object"
    cmd = [
        "/usr/bin/aws",
        "s3api",
        op,
        "--bucket",
        bucket,
        "--key",
        PREFIX + key,
        "--expected-bucket-owner",
        ACCOUNT,
        "--region",
        "us-east-2",
    ]
    # Inherit no credentials, profiles, endpoint overrides or proxy settings.
    env = {
        "PATH": "/usr/bin:/bin",
        "HOME": "/nonexistent",
        "AWS_CONFIG_FILE": "/dev/null",
        "AWS_SHARED_CREDENTIALS_FILE": "/dev/null",
        "BOTO_CONFIG": "/dev/null",
        "AWS_EC2_METADATA_V1_DISABLED": "true",
        "AWS_MAX_ATTEMPTS": "2",
        "AWS_PAGER": "",
    }
    with tempfile.TemporaryDirectory() as work:
        path = Path(work) / "record"
        if body is None:
            cmd += ["--range", f"bytes=0-{LIMIT}", str(path)]
        else:
            path.write_bytes(body)
            cmd += ["--body", str(path)]
            if suffix == "json":
                cmd += ["--if-none-match", "*"]
        result = subprocess.run(
            cmd, env=env, check=False, capture_output=True, timeout=10
        )
        if result.returncode == 0:
            if body is not None:
                return
            raw = path.read_bytes()
            check(0 < len(raw) <= LIMIT)
            return raw
        if body is None and any(
            code in result.stderr
            for code in (b"(NoSuchKey)", b"(404)", b"(AccessDenied)", b"(403)")
        ):
            # Without ListBucket, absent keys are reported as AccessDenied.
            return None
        if (
            body is not None
            and suffix == "json"
            and b"(PreconditionFailed)" in result.stderr
        ):
            check(transfer(bucket, key) == body)
            return
        raise OSError("S3 exchange failed")


def poll(bucket, slot, sent):
    check(slot in SLOTS)
    name = slot + ".json"
    path = ROOT / "requests" / name
    ready = ROOT / "ready" / name
    if read(ready) is not None:
        return
    raw = read(path)
    if raw is None:
        return
    req = json.loads(raw, object_pairs_hook=unique)
    seat = req["seat"]
    check(
        set(req) == {"seat", "tailnet", "device"}
        and seat["Slot"] == slot
        and seat["IP"] == SLOTS[slot]
        and seat["Generation"] == "g1"
        and seat["Size"] == "standard"
    )
    if slot not in sent:
        transfer(bucket, "requests/" + name, raw)
        sent[slot] = (raw, 0)
    previous, last = sent[slot]
    check(previous == raw)

    # Only the value signed off by the controller advances a heartbeat.
    # A retry or a later S3 LastModified must never extend its lifetime.
    lease = read(path.with_suffix(".lease"))
    if lease is not None:
        ts = json.loads(lease)
        check(type(ts) is int)
        if ts > last and 0 <= int(time.time()) - ts <= 90:
            transfer(bucket, f"requests/{slot}.lease", lease)
            sent[slot] = (raw, ts)

    # A worker can finish after an authenticated client disconnects.
    body = transfer(bucket, "ready/" + name)
    if body is None:
        return
    result = json.loads(body, object_pairs_hook=unique)
    instance = result["seat"]["Instance"]
    cert = ssl.PEM_cert_to_DER_cert(req["device"]["client_cert_pem"])
    fingerprint = hashlib.sha256(cert).hexdigest()
    check(
        set(result) == {"seat", "ssh_host_public_key", "guest_cert_pem"}
        and re.fullmatch(r"i-[0-9a-f]{17}", instance)
        and result["seat"] == dict(seat, Instance=instance, DeviceSHA256=fingerprint)
        and result["ssh_host_public_key"] != req["device"]["ssh_public_key"]
    )
    # Go independently validates the receipt, guest pin and EC2 identity.
    install(ready, body)


def run():
    os.umask(0o077)
    bucket = os.environ["TEAM_BUCKET"]
    for directory in (ROOT, ROOT / "requests", ROOT / "ready"):
        st = directory.lstat()
        check(stat.S_ISDIR(st.st_mode) and not st.st_mode & 0o027)
    sent = {}

    def sync(slot):
        try:
            poll(bucket, slot, sent)
        except (
            OSError,
            ValueError,
            TypeError,
            KeyError,
            RecursionError,
            subprocess.TimeoutExpired,
        ):
            # Never emit request contents or AWS error bodies.
            print(f"Team exchange pending for {slot}", file=sys.stderr, flush=True)

    with ThreadPoolExecutor(max_workers=4) as pool:
        while True:
            start = time.monotonic()
            list(pool.map(sync, SLOTS))
            time.sleep(max(0, 10 - (time.monotonic() - start)))


if __name__ == "__main__":
    run()
