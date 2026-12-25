#!/usr/bin/python3
"""One-shot pilot bridge. Only signed public reservations and receipts cross S3."""

import hashlib
import hmac
import http.client
import json
import os
import re
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path("/var/lib/miso-enrollment")
CONFIG = Path("/etc/miso-controller/pilot-exchange.json")
SLOT = "miso01"
LIMIT = 16384
ACCOUNT = "123456789012"


def check(value):
    if not value:
        raise ValueError("invalid pilot exchange")


def encoded(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


def mac(cfg, kind, data):
    return hmac.new(
        bytes.fromhex(cfg["key"]), kind.encode() + b"\0" + encoded(data), hashlib.sha256
    ).hexdigest()


def checked_file(path, root=False):
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        st = os.fstat(f.fileno())
        check(stat.S_ISREG(st.st_mode) and not st.st_mode & 0o037 and st.st_nlink == 1)
        if root:
            check(st.st_uid == 0)
        body = f.read(LIMIT + 1)
        check(len(body) <= LIMIT)
        return json.loads(body)


def validate(cfg):
    check(
        re.fullmatch(
            r"miso-workstations-foundation-miso-artifacts-[a-z0-9]+", cfg["bucket"]
        )
    )
    check(re.fullmatch(r"miso-exchange/[a-f0-9]{32}/", cfg["prefix"]))
    check(re.fullmatch(r"[a-f0-9]{64}", cfg["key"]))
    check(type(cfg["expires"]) is int and cfg["expires"] <= time.time() + 5400 + 60)
    for name in ("request", "ready"):
        u = urlsplit(cfg[name])
        check(
            u.scheme == "https"
            and u.netloc == cfg["bucket"] + ".s3.us-east-2.amazonaws.com"
            and u.path == "/" + cfg["prefix"] + name
            and u.query
            and not u.fragment
        )


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def transfer(url, body=None):
    headers = {"x-amz-expected-bucket-owner": ACCOUNT}
    request = urllib.request.Request(
        url, data=body, headers=headers, method="GET" if body is None else "PUT"
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)
    try:
        with opener.open(request, timeout=8) as response:
            check(response.status == 200 and response.url == url)
            raw = response.read(LIMIT + 1)
            check(len(raw) <= LIMIT)
            return raw
    except urllib.error.HTTPError as exc:
        exc.close()
        if exc.code in (403, 404) and body is None:
            return None
        raise


def install(path, result):
    body = encoded(result)
    check(len(body) <= LIMIT)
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


def poll(cfg, previous):
    path = ROOT / "requests" / (SLOT + ".json")
    try:
        req = checked_file(path)
        ts = checked_file(path.with_suffix(".lease"))
    except FileNotFoundError:
        return previous
    check(req["seat"]["Slot"] == SLOT and type(ts) is int)
    if ts != previous and 0 <= int(time.time()) - ts <= 90:
        data = {"request": req, "lease": ts}
        msg = encoded({"data": data, "mac": mac(cfg, "request", data)})
        check(len(msg) <= LIMIT)
        transfer(cfg["request"], msg)
        previous = ts
    # The worker may finish after the last poll. A receipt never authorizes a launch.
    raw = transfer(cfg["ready"])
    if raw is not None:
        msg = json.loads(raw)
        data = msg["data"]
        check(hmac.compare_digest(msg["mac"], mac(cfg, "ready", data)))
        check(data["request"] == req and time.time() < cfg["expires"])
        install(ROOT / "ready" / path.name, data["result"])
    return previous


def run():
    os.umask(0o077)
    cfg = checked_file(CONFIG, root=True)
    validate(cfg)
    sent = None
    while time.time() < cfg["expires"]:
        if (ROOT / "ready" / (SLOT + ".json")).exists():
            return
        try:
            sent = poll(cfg, sent)
        except (OSError, http.client.HTTPException):
            print("Pilot exchange transport pending", file=sys.stderr, flush=True)
        time.sleep(3)
    sys.exit("Pilot exchange expired")


if __name__ == "__main__":
    try:
        run()
    except Exception:  # noqa: BLE001 - URLs contain temporary credentials
        # The URL may include temporary authorization. Never print exceptions.
        sys.exit("Invalid pilot exchange")
