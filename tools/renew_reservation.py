"""Stage a device renewal from verified offline copies. Never install the output."""

import argparse
import os
import re
from pathlib import Path

import enroll
from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as fmt
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage


def ssh_key(text):
    key = fmt.load_ssh_public_key(text.encode("ascii"))
    if (
        not isinstance(key, Ed25519PublicKey)
        or key.public_bytes(fmt.Encoding.OpenSSH, fmt.PublicFormat.OpenSSH).decode()
        != text
    ):
        raise ValueError("invalid SSH public key")
    return key.public_bytes_raw()


def rotate(request, ready, renewal, tailnet):
    if (
        set(request) != {"seat", "tailnet", "device"}
        or request["tailnet"] != tailnet
        or set(request["device"]) != {"client_cert_pem", "ssh_public_key"}
        or set(ready) != {"seat", "ssh_host_public_key", "guest_cert_pem"}
    ):
        raise ValueError("unexpected reservation or receipt")

    seat, device = request["seat"], request["device"]
    enroll.validate_owner(seat)
    enroll.validate_owner(ready["seat"], enrolled=True)
    if (
        not seat.items() <= ready["seat"].items()
        or seat["Size"] != "standard"
        or not re.fullmatch("[0-9a-f]{32}", seat["Owner"])
        or device["client_cert_pem"] != renewal["previous_cert_pem"]
    ):
        raise ValueError("reservation mismatch")

    # Reuse the operator's exact seat, prior fingerprint, public-key continuity,
    # self-signature, template and expiry checks, including expired old leaves.
    config = {
        "Tailnet": tailnet,
        "ControllerIP": "10.90.40.36",
        "Seats": [ready["seat"]],
    }
    (updated,) = enroll.renew(config, renewal)["Seats"]
    guest = enroll.enrollment_pin(
        ready["guest_cert_pem"],
        seat["Slot"] + "-" + seat["Generation"] + ".internal",
        Usage.SERVER_AUTH,
        180,
    )
    replacement = renewal["client_cert_pem"]
    keys = {
        ssh_key(device["ssh_public_key"]),
        ssh_key(ready["ssh_host_public_key"]),
        guest.public_key().public_bytes_raw(),
        enroll.device_pin(replacement).public_key().public_bytes_raw(),
    }
    if len(keys) != 4:
        raise ValueError("reused device or guest key")
    return (
        dict(request, device=dict(device, client_cert_pem=replacement)),
        dict(ready, seat=updated),
    )


def stage(directory, request, ready, renewal, tailnet):
    # Only create a new, private directory. No flags to install, overwrite
    # or point the outputs at production exchange files.
    for state in ("miso-enrollment", "miso-controller", "miso-provisioner"):
        if directory.resolve().is_relative_to((Path("/var/lib") / state).resolve()):
            raise ValueError("use an offline staging directory")
    for path in (request, ready, renewal):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 16384:
            raise ValueError("expected small regular snapshot files")
    next_request, next_ready = rotate(
        enroll.read_object(request),
        enroll.read_object(ready),
        enroll.read_object(renewal),
        tailnet,
    )
    directory.mkdir(mode=0o700, exist_ok=False)
    enroll.save(directory / "request.json", next_request)
    enroll.save(directory / "ready.json", next_ready)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--request", type=Path, required=True)
    parser.add_argument("--ready", type=Path, required=True)
    parser.add_argument("--public", type=Path, required=True)
    parser.add_argument("--tailnet", required=True)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        stage(args.directory, args.request, args.ready, args.public, args.tailnet)
    except (
        AttributeError,
        KeyError,
        OSError,
        TypeError,
        ValueError,
        InvalidSignature,
        UnsupportedAlgorithm,
        x509.ExtensionNotFound,
        x509.DuplicateExtension,
        x509.UnsupportedGeneralNameType,
    ):
        parser.error(
            "cannot stage renewal. Check the verified pair, identity and new output directory"
        )
