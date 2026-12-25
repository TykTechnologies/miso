"""Bounded transfer between a verified Mac operator and the isolated pilot controller."""

import hashlib
import hmac
import json
import re
import secrets
import time

import enroll
import selfservice
from pilot import ACCOUNT, REGION, require

SLOT = "miso01"
LIMIT = 16384


def client():
    import boto3
    from botocore.config import Config

    return boto3.client(
        "s3",
        config=Config(
            region_name=REGION,
            ignore_configured_endpoint_urls=True,
            signature_version="s3v4",
            s3={"addressing_style": "virtual"},
        ),
    )


def params(cfg, kind):
    require(
        re.fullmatch(
            r"miso-workstations-foundation-miso-artifacts-[a-z0-9]+", cfg["bucket"]
        )
        and re.fullmatch(r"miso-exchange/[0-9a-f]{32}/", cfg["prefix"])
        and kind in ("request", "ready"),
        "unapproved exchange",
    )
    return {
        "Bucket": cfg["bucket"],
        "Key": cfg["prefix"] + kind,
        "ExpectedBucketOwner": ACCOUNT,
    }


def issue(s3, bucket, ttl=5400):
    """Private output. Install only via the controller's protected bootstrap path."""
    require(type(ttl) is int and 0 < ttl <= 5400, "invalid exchange duration")
    cfg = {
        "bucket": bucket,
        "prefix": "miso-exchange/" + secrets.token_hex(16) + "/",
        "key": secrets.token_hex(32),
        "expires": int(time.time()) + ttl,
    }
    for direction, op in (("request", "put_object"), ("ready", "get_object")):
        cfg[direction] = s3.generate_presigned_url(
            op, Params=params(cfg, direction), ExpiresIn=ttl
        )
    return cfg


def encoded(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("ascii")


def mac(cfg, kind, data):
    require(0 < cfg["expires"] - time.time() <= 5460, "expired pilot exchange")
    return hmac.new(
        bytes.fromhex(cfg["key"]), kind.encode() + b"\0" + encoded(data), hashlib.sha256
    ).hexdigest()


def read(s3, cfg, name):
    resp = s3.get_object(**params(cfg, name))
    stream = resp["Body"]
    try:
        raw = stream.read(LIMIT + 1)
        require(len(raw) <= LIMIT, "oversize exchange")
        return raw
    finally:
        stream.close()


def receive(s3, cfg, requests, identity, public, tailnet):
    """Import a fresh controller-authenticated heartbeat without extending its lifetime."""
    try:
        raw = read(s3, cfg, "request")
    except s3.exceptions.NoSuchKey:
        return False
    msg = json.loads(raw)
    data = msg["data"]
    require(
        hmac.compare_digest(msg["mac"], mac(cfg, "request", data)), "invalid exchange"
    )
    req = data["request"]
    ts = data["lease"]
    seat = req["seat"]
    require(
        set(req) == {"seat", "device", "tailnet"}
        and req["tailnet"] == tailnet
        and tailnet
        and req["device"] == public
        and set(public) == {"client_cert_pem", "ssh_public_key"}
        and set(identity) == {"Login", "Node", "UserID"}
        and identity["Login"] == "pilot@example.org"
        and type(identity["UserID"]) is int
        and identity["UserID"] > 0
        and isinstance(identity["Node"], str)
        and identity["Node"].strip()
        and type(seat["UserID"]) is int
        and seat
        == dict(
            identity,
            Slot=SLOT,
            Generation="g1",
            IP="10.90.41.133",
            Size="standard",
            Owner=seat["Owner"],
        )
        and re.fullmatch(r"[0-9a-f]{32}", seat["Owner"])
        and type(ts) is int,
        "reservation does not match approved user, device or slot",
    )
    if not 0 <= int(time.time()) - ts <= 90:
        return False
    path = requests / (SLOT + ".json")
    lease = path.with_suffix(".lease")
    if path.exists():
        require(selfservice.read_message(path) == req, "reservation changed")
    else:
        selfservice.publish(path, req)
    if lease.exists() and selfservice.read_message(lease) > ts:
        return False
    selfservice.publish(lease, ts, replace=True)
    return True


def deliver(s3, cfg, requests, ready):
    """Publish one worker result matching the accepted reservation, checking readback."""
    req = selfservice.read_message(requests / (SLOT + ".json"))
    result = selfservice.read_message(ready / (SLOT + ".json"))
    seat = result["seat"]
    fp = enroll.fingerprint(enroll.device_pin(req["device"]["client_cert_pem"]))
    require(
        set(result) == {"seat", "guest_cert_pem", "ssh_host_public_key"}
        and seat == dict(req["seat"], Instance=seat["Instance"], DeviceSHA256=fp)
        and re.fullmatch(r"i-[0-9a-f]{17}", seat["Instance"])
        and seat["Slot"] == SLOT
        and result["ssh_host_public_key"].startswith("ssh-ed25519 ")
        and result["ssh_host_public_key"] != req["device"]["ssh_public_key"],
        "invalid worker response",
    )
    enroll.trusted_pin(
        result["guest_cert_pem"], "miso01-g1.internal", enroll.Usage.SERVER_AUTH
    )
    data = {"request": req, "result": result}
    raw = encoded({"data": data, "mac": mac(cfg, "ready", data)})
    require(len(raw) <= LIMIT, "oversize worker response")
    try:
        s3.put_object(**params(cfg, "ready"), Body=raw, IfNoneMatch="*")
    except s3.exceptions.ClientError as exc:
        if exc.response["Error"]["Code"] != "PreconditionFailed":
            raise
    require(read(s3, cfg, "ready") == raw, "receipt did not match")


def cleanup(s3, cfg):
    for name in ("request", "ready"):
        s3.delete_object(**params(cfg, name))
