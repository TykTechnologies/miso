"""Single-host team enrollment worker. Run under the dedicated worker UID."""

import fcntl
import json
import os
import re
import stat
import sys
import threading
import time
from pathlib import Path

import enroll
import pilot
import selfservice
from pilot import require

ROOT = Path("/var/lib/miso-worker")
PREFIX = "team/shared/v1/"
REQUESTS = PREFIX + "requests/"
READY = PREFIX + "ready/"
LIMITS = selfservice.TEAM_LIMITS
MAX_BYTES = 16384
INTERVAL = 10
POOL = {s["Slot"]: s for s in enroll.TEAM_POOL}


def aws_code(error):
    response = getattr(error, "response", None)
    if not isinstance(response, dict) or not isinstance(response.get("Error"), dict):
        return ""
    code = response["Error"].get("Code", "")
    return (
        code
        if isinstance(code, str) and re.fullmatch(r"[A-Za-z0-9.]{1,64}", code)
        else ""
    )


def report(stage, error):
    # Exceptions and tracebacks may include request data or AWS credentials.
    location = ""
    tb = error.__traceback__
    while tb:
        code = tb.tb_frame.f_code
        name = Path(code.co_filename).name
        if code.co_name != "require" and name in (
            "pilot.py",
            "selfservice.py",
            "team_worker.py",
            "enroll.py",
            "team_templates.py",
        ):
            location = f"{name}:{tb.tb_lineno} {code.co_name}"
        tb = tb.tb_next
    print(
        "Team worker",
        stage,
        type(error).__name__,
        aws_code(error),
        location,
        file=sys.stderr,
        flush=True,
    )


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate field")
    return obj


def fresh(ts):
    return type(ts) is int and 0 <= int(time.time()) - ts <= 90


class Exchange:
    def __init__(self, root, bucket):
        require(
            re.fullmatch("[a-z0-9][a-z0-9-]{1,61}[a-z0-9]", bucket), "invalid bucket"
        )
        self.state, self.requests, self.ready = (
            root / name for name in ("state", "requests", "ready")
        )
        for directory in (self.state, self.requests, self.ready):
            st = directory.lstat()
            require(
                stat.S_ISDIR(st.st_mode)
                and stat.S_IMODE(st.st_mode) == 0o700
                and st.st_uid == os.geteuid(),
                "private worker directory required",
            )
        self.s3 = pilot.connect("s3")
        self.params = {"Bucket": bucket, "ExpectedBucketOwner": pilot.ACCOUNT}
        self.sent = {}

    def get(self, key):
        response = self.s3.get_object(
            **self.params, Key=key, Range=f"bytes=0-{MAX_BYTES}"
        )
        stream = response["Body"]
        try:
            data = stream.read(MAX_BYTES + 1)
            require(0 < len(data) <= MAX_BYTES, "invalid object length")
            return json.loads(data, object_pairs_hook=unique)
        finally:
            stream.close()

    def receive(self, slot, cfg):
        # S3 timestamps are not evidence of a live, authenticated client.
        require(slot in POOL, "unknown slot")
        request = self.requests / (slot + ".json")
        lease = request.with_suffix(".lease")
        ts = self.get(REQUESTS + lease.name)
        if not fresh(ts) or (lease.exists() and selfservice.read_message(lease) >= ts):
            return
        req = self.get(REQUESTS + request.name)
        selfservice.validate_request(req, POOL[slot], cfg, [])
        if request.exists():
            require(selfservice.read_message(request) == req, "reservation changed")
        else:
            if not fresh(ts):
                return
            selfservice.publish(request, req)
            print("Team reservation received", slot, flush=True)
        if fresh(ts):
            selfservice.publish(lease, ts, replace=True)

    def receive_all(self):
        cfg, _ = selfservice.policy(self.state, LIMITS)
        keys = set()
        pages = self.s3.get_paginator("list_objects_v2")
        for page in pages.paginate(**self.params, Prefix=REQUESTS):
            keys.update(item["Key"] for item in page.get("Contents", ()))
        # Only local, policy-defined names may ever become paths or S3 keys.
        for slot in POOL:
            name = slot + ".json"
            if (
                (self.ready / name).exists()
                or REQUESTS + name not in keys
                or REQUESTS + slot + ".lease" not in keys
            ):
                continue
            try:
                self.receive(slot, cfg)
            except Exception as exc:  # noqa: BLE001 - isolate bad reservations
                report("receive " + slot, exc)

    def refresh(self, stop):
        while not stop.is_set():
            try:
                self.receive_all()
            except Exception as exc:  # noqa: BLE001 - let leases expire on transport failure
                report("poll", exc)
            stop.wait(INTERVAL)

    def send(self, slot):
        require(slot in POOL, "unknown slot")
        receipt = self.ready / (slot + ".json")
        if receipt.exists():
            name = receipt.name
            record = selfservice.read_message(receipt)
            require(record["seat"]["Slot"] == slot, "receipt mismatch")
            options = {"IfNoneMatch": "*"}
        else:
            path = receipt.with_suffix(".error")
            if not path.exists():
                return
            name = path.name
            record = selfservice.read_message(path)
            if not fresh(record):
                return
            options = {}
        if self.sent.get(name) == record:
            return
        raw = json.dumps(record, separators=(",", ":")).encode("ascii")
        require(len(raw) <= MAX_BYTES, "oversize receipt")
        try:
            self.s3.put_object(**self.params, Key=READY + name, Body=raw, **options)
        except Exception as exc:
            if not options or aws_code(exc) != "PreconditionFailed":
                raise
            require(self.get(READY + name) == record, "immutable receipt changed")
        self.sent[name] = record
        if options:
            print("Team receipt published", slot, flush=True)

    def provision(self):
        # Always retry a pending journal, including grant closure after expiry.
        # selfservice checks the original heartbeat before each new launch.
        try:
            selfservice.run(self.state, self.requests, self.ready, limits=LIMITS)
        except Exception as exc:  # noqa: BLE001 - retain the journal, never print its contents
            report("provision", exc)
            # selfservice reports new launch failures. A recovery pass can
            # fail outside its report_failure context, e.g. during a timeout.
            pending = self.state / "pending" / "seat.json"
            if pending.exists():
                slot = enroll.read_object(pending)["Slot"]
                require(slot in POOL, "unknown pending assignment")
                if not (self.ready / (slot + ".json")).exists():
                    selfservice.publish(
                        self.ready / (slot + ".error"), int(time.time()), replace=True
                    )

    def publish_all(self):
        for slot in POOL:
            try:
                self.send(slot)
            except Exception as exc:  # noqa: BLE001 - retry durable records independently
                report("publish " + slot, exc)


def run(root, bucket, stop):
    with selfservice.team():
        bridge = Exchange(root, bucket)
        # selfservice.run locks a single provisioning pass. Keep a separate
        # lifetime lock to serialize the S3 importer and receipt publisher.
        with (bridge.state / "exchange.lock").open("a") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            thread = threading.Thread(target=bridge.refresh, args=(stop,), daemon=True)
            thread.start()
            print("Team worker polling", len(POOL), "slots", flush=True)
            try:
                bridge.publish_all()
                while not stop.is_set():
                    bridge.provision()
                    bridge.publish_all()
                    stop.wait(INTERVAL)
            finally:
                stop.set()
                thread.join()


if __name__ == "__main__":
    os.umask(0o077)
    try:
        run(ROOT, os.environ["TEAM_BUCKET"], threading.Event())
    except Exception as exc:  # noqa: BLE001 - leave restart to systemd
        report("stopped", exc)
        sys.exit(1)
