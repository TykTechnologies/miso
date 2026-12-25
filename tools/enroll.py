"""Private assembly of a pilot seat and review of device renewals.
Operator tooling only. Never copy SSH client keys or device seeds to AWS.
Run device locally on the developer Mac. Exchange only public.json and the
operator's verified config.json over an authenticated channel.
Renew emits config_json and its updated seat.json. Compare with the current controller
configuration again before applying the single fingerprint change.
Add-seat and remove-seat plan public controller files from a reviewed snapshot.
Neither command reads private keys or applies the plan.
"""

import argparse
import base64
import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization as fmt
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.x509.oid import ExtendedKeyUsageOID as Usage
from cryptography.x509.oid import NameOID

UTC = timezone.utc  # noqa: UP017 - Amazon Linux 2023 system Python 3.9

# Guest addresses .132 through .190 inclusive in the deployment /26.
MAX_FLEET = 59

# Set only by the isolated, single-process operator context in selfservice.
TEAM = False
TEAM_POOL = [
    {"Slot": f"miso{n:02d}", "Generation": "g1", "IP": f"10.90.41.{132 + n}"}
    for n in range(2, 22)
]
FIRST_SEAT = None
FIRST_SLOT = {"Slot": "miso01", "Generation": "g1", "IP": "10.90.41.133"}


def controller_ip():
    if TEAM:
        return "10.90.41.37"
    return "10.90.41.36" if FIRST_SEAT else "10.90.40.36"


def encode(data):
    return base64.b64encode(data).decode("ascii")


def certificate(name, purposes, days):
    key = Ed25519PrivateKey.generate()
    now = datetime.now(UTC)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage(purposes), critical=False)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(name)]), critical=False
        )
    )
    return key, builder.sign(key, None)


def secret_key(key, ssh=False):
    return key.private_bytes(
        fmt.Encoding.PEM,
        fmt.PrivateFormat.OpenSSH if ssh else fmt.PrivateFormat.PKCS8,
        fmt.NoEncryption(),
    )


def public(key):
    return (
        key.public_key()
        .public_bytes(fmt.Encoding.OpenSSH, fmt.PublicFormat.OpenSSH)
        .decode()
    )


def save(path, obj):
    with path.open("xb") as f:
        f.write(obj if isinstance(obj, bytes) else json.dumps(obj, indent=2).encode())


def device(directory):
    key, cert = certificate("device.internal", [Usage.CLIENT_AUTH], 30)
    ssh = Ed25519PrivateKey.generate()
    save(directory / "device.seed", (encode(key.private_bytes_raw()) + "\n").encode())
    save(directory / "id_ed25519", secret_key(ssh, ssh=True))
    save(
        directory / "public.json",
        {
            "client_cert_pem": cert.public_bytes(fmt.Encoding.PEM).decode(),
            "ssh_public_key": public(ssh),
        },
    )


def trusted_pin(pem, name, purpose, *, allow_expired=False):
    cert = x509.load_pem_x509_certificate(pem.encode())
    if not isinstance(cert.public_key(), Ed25519PublicKey):
        raise TypeError("expected Ed25519 certificate")
    now = datetime.now(UTC)
    if (
        cert.public_bytes(fmt.Encoding.PEM).decode() != pem
        or cert.not_valid_before_utc > now
        or cert.not_valid_before_utc >= cert.not_valid_after_utc
        or (not allow_expired and now >= cert.not_valid_after_utc)
        or cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
        or list(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
        != [purpose]
        or list(
            cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        )
        != [x509.DNSName(name)]
    ):
        raise ValueError("unexpected certificate")
    cert.verify_directly_issued_by(cert)
    return cert


def enrollment_pin(pem, name, purpose, days, *, allow_expired=False):
    cert = trusted_pin(pem, name, purpose, allow_expired=allow_expired)
    if cert.not_valid_after_utc - cert.not_valid_before_utc > timedelta(
        days=days, minutes=5
    ):
        raise ValueError("certificate exceeds renewal period")
    if (
        cert.subject != x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
        or len(cert.extensions) != 3
        or any(
            ext.critical != isinstance(ext.value, x509.BasicConstraints)
            for ext in cert.extensions
        )
    ):
        raise ValueError("invalid certificate template")
    return cert


def device_pin(pem, *, previous=False):
    return enrollment_pin(
        pem, "device.internal", Usage.CLIENT_AUTH, 30, allow_expired=previous
    )


def fingerprint(cert):
    return hashlib.sha256(cert.public_bytes(fmt.Encoding.DER)).hexdigest()


def validate_owner(owner, *, enrolled=False):
    fields = {
        "Slot",
        "Generation",
        "Owner",
        "IP",
        "Size",
        "Login",
        "UserID",
        "Node",
    }
    if enrolled:
        fields.update(("Instance", "DeviceSHA256"))
    if (
        not isinstance(owner, dict)
        or set(owner) != fields
        or not all(isinstance(owner[k], str) for k in fields - {"UserID"})
    ):
        raise ValueError("unexpected seat fields")
    if enrolled and not (
        re.fullmatch("i-[0-9a-f]{17}", owner["Instance"])
        and re.fullmatch("[0-9a-f]{64}", owner["DeviceSHA256"])
    ):
        raise ValueError("invalid seat identity")
    if not all(
        re.fullmatch("[a-z0-9][a-z0-9-]{0,23}", owner[k])
        for k in ("Slot", "Generation")
    ):
        raise ValueError("invalid assignment")
    if TEAM and (
        owner["Size"] != "standard"
        or not any(slot.items() <= owner.items() for slot in TEAM_POOL)
    ):
        raise ValueError("unexpected team assignment")
    if FIRST_SEAT and not (
        FIRST_SLOT.items() <= owner.items()
        and FIRST_SEAT.items() <= owner.items()
        and owner["Size"] == "standard"
    ):
        raise ValueError("unexpected first-seat assignment")
    addr = ipaddress.IPv4Address(owner["IP"])
    if not (
        str(addr) == owner["IP"]
        and addr in ipaddress.ip_network(controller_ip().rsplit(".", 1)[0] + ".128/26")
        and 132 <= addr.packed[3] <= 190
        and re.fullmatch("[A-Za-z0-9_-]{4,64}", owner["Owner"])
        and re.fullmatch("[A-Za-z0-9._+-]+@example[.]org", owner["Login"])
        and owner["Node"].strip()
        and type(owner["UserID"]) is int
        and 0 < owner["UserID"] < 2**63
        and owner["Size"] in ("standard", "memory", "large")
    ):
        raise ValueError("invalid owner or address")


def prepare_controller(directory):
    """Generate fresh controller keys for an empty dynamic fleet."""
    if not (FIRST_SEAT or TEAM) or directory.stat().st_mode & 0o077:
        raise ValueError("isolated or team mode and a private directory required")
    key, relay = certificate("relay.internal", [Usage.CLIENT_AUTH], 180)
    front_key, front = certificate("controller.internal", [Usage.SERVER_AUTH], 180)
    pins = {
        "front": front.public_bytes(fmt.Encoding.PEM),
        "relay": relay.public_bytes(fmt.Encoding.PEM),
    }
    save(directory / "controller-pins.json", {k: v.decode() for k, v in pins.items()})
    save(
        directory / "relay.json",
        {
            "server_cert_pem": encode(pins["front"]),
            "server_key_pem": encode(secret_key(front_key)),
            "guest_ca_pem": "",
            "client_cert_pem": encode(pins["relay"]),
            "client_key_pem": encode(secret_key(key)),
        },
    )


def prepare(directory, owner, device_info, pins, address=None):
    if address is not None:
        ip, _, port = address.partition(":")
        if port != "443" or ipaddress.IPv4Address(ip) not in ipaddress.ip_network(
            "100.64.0.0/10"
        ):
            raise ValueError("expected controller tailnet IPv4 address on port 443")
    validate_owner(owner)
    slot, gen = owner["Slot"], owner["Generation"]
    client = device_pin(device_info["client_cert_pem"])
    ssh_key = fmt.load_ssh_public_key(device_info["ssh_public_key"].encode())
    if not isinstance(ssh_key, Ed25519PublicKey) or ssh_key == client.public_key():
        raise ValueError("separate Ed25519 keys required")
    if (
        ssh_key.public_bytes(fmt.Encoding.OpenSSH, fmt.PublicFormat.OpenSSH).decode()
        != device_info["ssh_public_key"]
    ):
        raise ValueError("non-canonical SSH key")
    owner["DeviceSHA256"] = fingerprint(client)
    server, guest = certificate(f"{slot}-{gen}.internal", [Usage.SERVER_AUTH], 180)
    if pins is None:
        key, relay = certificate("relay.internal", [Usage.CLIENT_AUTH], 180)
        front_key, front = certificate("controller.internal", [Usage.SERVER_AUTH], 180)
        save(
            directory / "controller-pins.json",
            {
                "front": front.public_bytes(fmt.Encoding.PEM).decode(),
                "relay": relay.public_bytes(fmt.Encoding.PEM).decode(),
            },
        )
    else:
        relay = trusted_pin(pins["relay"], "relay.internal", Usage.CLIENT_AUTH)
        front = trusted_pin(pins["front"], "controller.internal", Usage.SERVER_AUTH)
    ssh = Ed25519PrivateKey.generate()
    controller = relay.public_bytes(fmt.Encoding.PEM)
    guest_cert = guest.public_bytes(fmt.Encoding.PEM)
    save(
        directory / "guest.json",
        {
            "server_cert_pem": encode(guest_cert),
            "server_key_pem": encode(secret_key(server)),
            "controller_ca_pem": encode(controller),
            "controller_ip": controller_ip(),
            "auto": True,
            "ssh_public_key": device_info["ssh_public_key"],
            "ssh_host_private_key": encode(secret_key(ssh, ssh=True)),
        },
    )
    save(directory / "guest.crt", guest_cert)
    if pins is None:
        save(
            directory / "relay.json",
            {
                "server_cert_pem": encode(front.public_bytes(fmt.Encoding.PEM)),
                "server_key_pem": encode(secret_key(front_key)),
                "guest_ca_pem": encode(guest_cert),
                "client_cert_pem": encode(controller),
                "client_key_pem": encode(secret_key(key)),
            },
        )
    save(directory / "seat.json", owner)
    save(
        directory / "client.json",
        {
            **({"address": address} if address is not None else {}),
            "slot": slot,
            "generation": gen,
            "server_ca_pem": front.public_bytes(fmt.Encoding.PEM).decode(),
            "client_cert_pem": device_info["client_cert_pem"],
            "ssh_host_public_key": public(ssh),
        },
    )


def read_object(path):
    def unique(pairs):
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate JSON field")
        return obj

    obj = json.loads(path.read_bytes(), object_pairs_hook=unique)
    if not isinstance(obj, dict):
        raise TypeError("expected JSON object")
    return obj


def validate_config(current):
    counts = range(1, MAX_FLEET + 1)
    if TEAM:
        counts = range(len(TEAM_POOL) + 1)
        if isinstance(current, dict) and "Enrollment" in current:
            current = current.copy()
            if (
                current.pop("Enrollment") != {"Pool": TEAM_POOL}
                or current.get("Seats") != []
            ):
                raise ValueError("unexpected team policy")
    elif FIRST_SEAT:
        counts = range(2)
    if FIRST_SEAT and isinstance(current, dict) and "Enrollment" in current:
        current = current.copy()
        pin = current.pop("Enrollment")
        if (
            pin != {"Pool": [FIRST_SLOT], "Pilot": FIRST_SEAT}
            or type(pin["Pilot"]["UserID"]) is not int
            or current.get("Seats") != []
        ):
            raise ValueError("unexpected first-seat policy")
    if (
        not isinstance(current, dict)
        or set(current) != {"Tailnet", "ControllerIP", "Seats"}
        or not isinstance(current["Tailnet"], str)
        or not current["Tailnet"].strip()
        or current["ControllerIP"] != controller_ip()
        or not isinstance(current["Seats"], list)
        or len(current["Seats"]) not in counts
    ):
        raise ValueError("invalid controller configuration")
    seen = set()
    for seat in current["Seats"]:
        validate_owner(seat, enrolled=True)
        ids = {(k, v) for k, v in seat.items() if k not in ("Size", "Generation")}
        ids.add(("alias", seat["Slot"] + "-" + seat["Generation"]))
        if seen.intersection(ids):
            raise ValueError("duplicate seat assignment")
        seen.update(ids)


def seat_arns(seats):
    if FIRST_SEAT and not seats:
        return "none"
    return ",".join(
        "arn:aws:ec2:us-east-2:123456789012:instance/" + seat["Instance"]
        for seat in seats
    )


def _inventory_pins(current, guest_bundle, instance_arns, *, retiring=None):
    validate_config(current)
    seats = current["Seats"]
    if instance_arns != seat_arns(seats):
        raise ValueError("expected exact ordered instance ARNs")
    if not isinstance(guest_bundle, bytes) or not guest_bundle:
        raise ValueError("expected a PEM bundle")
    end = b"-----END CERTIFICATE-----\n"
    *parts, tail = guest_bundle.split(end)
    if tail or len(parts) != len(seats):
        raise ValueError("invalid guest trust bundle")
    pins = [part + end for part in parts]
    keys = set()
    for index, entry in enumerate(seats):
        pem = pins[index]
        name = f"{entry['Slot']}-{entry['Generation']}.internal"
        try:
            cert = enrollment_pin(
                pem.decode("ascii"),
                name,
                Usage.SERVER_AUTH,
                180,
                allow_expired=entry == retiring,
            )
        except (
            TypeError,
            InvalidSignature,
            UnsupportedAlgorithm,
            x509.ExtensionNotFound,
            x509.DuplicateExtension,
            x509.UnsupportedGeneralNameType,
        ) as error:
            raise ValueError("invalid guest certificate") from error
        key = cert.public_key().public_bytes_raw()
        if key in keys:
            raise ValueError("guest key reused")
        keys.add(key)
    return pins


def validate_inventory(current: dict, guest_bundle: bytes, instance_arns: str) -> None:
    """Require one current, distinct pin and exact ARN per seat in order."""
    _inventory_pins(current, guest_bundle, instance_arns)


def plan(
    current,
    guest_bundle: bytes,
    instance_arns: str,
    seat: dict,
    guest_cert: bytes,
    *,
    remove: bool,
) -> tuple[dict, bytes, str]:
    """Review a single enrollment change, never modifying the supplied inventory."""
    validate_owner(seat, enrolled=True)
    if type(remove) is not bool or not isinstance(guest_cert, bytes):
        raise ValueError("invalid seat plan")
    pins = _inventory_pins(
        current, guest_bundle, instance_arns, retiring=seat if remove else None
    )
    seats = [s.copy() for s in current["Seats"]]
    if remove:
        if seat not in seats:
            raise ValueError("stale or unknown assignment")
        index = seats.index(seat)
        if pins[index] != guest_cert:
            raise ValueError("stale guest certificate")
        del seats[index], pins[index]
    else:
        seats.append(seat.copy())
        pins.append(guest_cert)
    candidate = dict(current, Seats=seats), b"".join(pins), seat_arns(seats)
    validate_inventory(*candidate)
    return candidate


def renew(current, request):
    validate_config(current)
    if set(request) != {
        "slot",
        "generation",
        "previous_cert_pem",
        "client_cert_pem",
    } or not all(isinstance(v, str) for v in request.values()):
        raise ValueError("invalid renewal request")
    target = None
    for seat in current["Seats"]:
        if (
            seat["Slot"] == request["slot"]
            and seat["Generation"] == request["generation"]
        ):
            target = seat
    old = device_pin(request["previous_cert_pem"], previous=True)
    new = device_pin(request["client_cert_pem"])
    if target is None or fingerprint(old) != target["DeviceSHA256"]:
        raise ValueError("stale or mismatched seat or fingerprint")
    if (
        new.public_key() != old.public_key()
        or new.not_valid_after_utc <= old.not_valid_after_utc
    ):
        raise ValueError("expected a later expiry on the same key")
    replacement = fingerprint(new)
    seats = [
        dict(s, DeviceSHA256=replacement) if s is target else s
        for s in current["Seats"]
    ]
    candidate = dict(current, Seats=seats)
    validate_config(candidate)
    return candidate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    fleet_modes = ("add-seat", "remove-seat")
    parser.add_argument("mode", choices=("device", "prepare", "renew", *fleet_modes))
    parser.add_argument("directory", type=Path)
    parser.add_argument("--assignment", type=Path)
    parser.add_argument("--public", type=Path)
    parser.add_argument(
        "--address", help="verified controller IPv4 address with :443 for prepare"
    )
    parser.add_argument(
        "--current",
        type=Path,
        help="verified config_json, guest_ca_pem and InstanceArns directory",
    )
    parser.add_argument(
        "--seat", type=Path, help="public seat.json and guest.crt directory"
    )
    parser.add_argument("--instance-id", help="independently verified guest EC2 ID")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--new-controller", action="store_true")
    group.add_argument("--pins", type=Path)
    args = parser.parse_args()
    if args.address is not None and args.mode != "prepare":
        parser.error("--address requires prepare")
    fleet_args = (args.current, args.seat, args.instance_id)
    if args.mode in fleet_modes:
        if not all(fleet_args) or any(
            (args.assignment, args.public, args.pins, args.new_controller)
        ):
            parser.error("seat plans require only --current, --seat and --instance-id")
    elif any(v is not None for v in fleet_args):
        parser.error("seat planning arguments require add-seat or remove-seat")
    if args.mode == "prepare" and not (
        args.assignment and args.public and (args.new_controller or args.pins)
    ):
        parser.error(
            "prepare requires assignment, public and either --new-controller or --pins"
        )
    os.umask(0o077)
    if args.mode == "renew" or args.mode in fleet_modes:
        try:
            if args.mode == "renew":
                if (
                    not (args.assignment and args.public)
                    or args.new_controller
                    or args.pins
                ):
                    parser.error("renew requires only --assignment and --public")
                request = read_object(args.public)
                candidate = renew(read_object(args.assignment), request)
                (seat,) = [
                    s for s in candidate["Seats"] if s["Slot"] == request["slot"]
                ]
            else:
                seat = read_object(args.seat / "seat.json")
                if seat.setdefault("Instance", args.instance_id) != args.instance_id:
                    parser.error("guest instance does not match seat")
                candidate, pins, arns = plan(
                    read_object(args.current / "config_json"),
                    (args.current / "guest_ca_pem").read_bytes(),
                    (args.current / "InstanceArns")
                    .read_bytes()
                    .decode("ascii")
                    .removesuffix("\n"),
                    seat,
                    (args.seat / "guest.crt").read_bytes(),
                    remove=args.mode == "remove-seat",
                )
        except (
            ValueError,
            KeyError,
            TypeError,
            InvalidSignature,
            x509.ExtensionNotFound,
            x509.DuplicateExtension,
        ):
            parser.error("invalid configuration, certificate or stale request")
        args.directory.mkdir(mode=0o700, exist_ok=False)
        if args.mode in fleet_modes:
            save(args.directory / "guest_ca_pem", pins)
            save(args.directory / "InstanceArns", arns.encode("ascii"))
        else:
            # Preserve exact matching on removal even after a pin renewal.
            save(args.directory / "seat.json", seat)
        save(args.directory / "config_json", candidate)
        return
    args.directory.mkdir(mode=0o700, exist_ok=False)
    if args.mode == "device":
        device(args.directory)
    else:
        prepare(
            args.directory,
            read_object(args.assignment),
            read_object(args.public),
            read_object(args.pins) if args.pins else None,
            args.address,
        )


if __name__ == "__main__":
    main()
