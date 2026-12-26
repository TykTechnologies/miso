"""Process Tailscale enrollment reservations once under a private worker lock."""

import argparse
import fcntl
import ipaddress
import json
import math
import os
import re
import shutil
import stat
import sys
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path

import costs
import enroll
import pilot
from pilot import require

# Deployment pins. Leave both unset on a fresh deployment. An operator
# retaining single-seat workstations must pin their instance IDs here in
# the reviewed bundle. No request, lease or runtime policy can set these.
ORIGINAL_INSTANCE = None
ISOLATED_INSTANCE = None


@contextmanager
def team():
    """Select only the dedicated team controller in a separate worker process."""
    require(
        not enroll.TEAM and enroll.FIRST_SEAT is None and not pilot.isolated(),
        "nested worker deployment",
    )
    saved = pilot.CONTROLLER, pilot.FOUNDATION, pilot.PERIMETER, pilot.PREFIX
    try:
        pilot.CONTROLLER = pilot.PROJECT + "-controller-team"
        pilot.FOUNDATION = pilot.PROJECT + "-foundation-miso"
        pilot.PERIMETER = pilot.PROJECT + "-perimeter-miso"
        pilot.PREFIX = "10.90.41"
        enroll.TEAM = True
        yield
    finally:
        enroll.TEAM = False
        pilot.CONTROLLER, pilot.FOUNDATION, pilot.PERIMETER, pilot.PREFIX = saved


@contextmanager
def first_seat(*, user_id, login, node):
    """Bind the one-shot operator process to the independently verified Mac.

    Use only in a dedicated single-threaded operator process. No request,
    reservation, environment setting or worker file can select this mode.
    """
    require(
        not pilot.isolated()
        and not enroll.TEAM
        and enroll.FIRST_SEAT is None
        and type(user_id) is int
        and 0 < user_id < 2**63
        and login == "pilot@example.org"
        and isinstance(node, str)
        and re.fullmatch("[A-Za-z0-9_-]{1,128}", node),
        "invalid operator identity or nested invocation",
    )
    saved = pilot.CONTROLLER, pilot.FOUNDATION, pilot.PERIMETER, pilot.PREFIX
    try:
        pilot.CONTROLLER, pilot.FOUNDATION, pilot.PERIMETER = (
            x + "-miso" for x in saved[:3]
        )
        pilot.PREFIX = "10.90.41"
        enroll.FIRST_SEAT = {"Login": login, "UserID": user_id, "Node": node}
        yield
    finally:
        enroll.FIRST_SEAT = None
        pilot.CONTROLLER, pilot.FOUNDATION, pilot.PERIMETER, pilot.PREFIX = saved


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def publish(path, value, *, shared=False, replace=False):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as out:
        tmp = Path(out.name)
        try:
            out.write(json.dumps(value).encode("ascii"))
            out.flush()
            os.fchmod(out.fileno(), 0o640 if shared else 0o600)
            os.fsync(out.fileno())
            if replace:
                os.replace(tmp, path)
            else:
                os.link(tmp, path)
                tmp.unlink()
            sync_dir(path.parent)
        finally:
            tmp.unlink(missing_ok=True)


def read_message(path):
    # Only controller-generated basenames from the operator's pool. Never
    # follow a link or block on a FIFO in the untrusted exchange directory.
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as f:
        st = os.fstat(f.fileno())
        require(
            stat.S_ISREG(st.st_mode) and not st.st_mode & 0o037 and st.st_nlink == 1,
            "unsafe message",
        )
        body = f.read(16385)
    require(len(body) <= 16384, "oversize message")

    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "duplicate field")
        return obj

    return json.loads(body, object_pairs_hook=unique)


def fresh(path):
    try:
        ts = read_message(path)
    except FileNotFoundError:
        return False
    return type(ts) is int and 0 <= int(time.time()) - ts <= 90


@dataclass(frozen=True)
class Limits:
    """Independent operator ceilings. Never populated from a reservation or policy."""

    seats: int = 5
    monthly_usd: int = 750


# CloudFormation launches overlap, but one writer owns the fleet lock, the
# inventory check and every durable checkpoint. No shared concurrent SDK calls.
TEAM_PARALLELISM = 3
TEAM_LIMITS = Limits(len(enroll.TEAM_POOL), 7300)


def retained_instances():
    """Account for existing single-seat guests during migration, if any."""
    pilots = {}
    if (pilot.isolated() or enroll.TEAM) and ORIGINAL_INSTANCE is not None:
        pilots[ORIGINAL_INSTANCE] = ("pilot01", "10.90.40.132", 250)
    if enroll.TEAM and ISOLATED_INSTANCE is not None:
        require(ISOLATED_INSTANCE not in pilots, "duplicate retained instance")
        pilots[ISOLATED_INSTANCE] = ("miso01", "10.90.41.133", 125)
    for instance in pilots:
        require(
            isinstance(instance, str) and re.fullmatch(r"i-[a-f0-9]{17}", instance),
            "invalid retained instance",
        )
    return pilots


def policy(root, limits=Limits()):
    require(
        type(limits.seats) is int
        and 1 <= limits.seats <= enroll.MAX_FLEET
        and type(limits.monthly_usd) is int
        and limits.monthly_usd > 0
        and (
            (ORIGINAL_INSTANCE is None and ISOLATED_INSTANCE is None)
            or (limits.seats <= TEAM_LIMITS.seats and limits.monthly_usd <= TEAM_LIMITS.monthly_usd)
        ),
        "invalid operator limits",
    )
    cfg = enroll.read_object(root / "provisioner.json")
    base = enroll.read_object(root / "config_json")
    if enroll.TEAM:
        enroll.validate_config(base)
        require(
            limits == TEAM_LIMITS
            and "Enrollment" in base
            and cfg["pool"] == enroll.TEAM_POOL
            and cfg["domain"] == "example.org"
            and cfg["controller_generation"] == "teamc1",
            "unexpected team allocation",
        )
        base.pop("Enrollment")
    elif pilot.isolated():
        require(limits.seats == Limits.seats and limits.monthly_usd <= TEAM_LIMITS.monthly_usd,
                "isolated pilot limits exceeded")
        enroll.validate_config(base)
        require(
            "Enrollment" in base
            and cfg["pool"] == [enroll.FIRST_SLOT]
            and cfg["domain"] == "example.org"
            and cfg["controller_generation"] == "misoc1",
            "unexpected isolated allocation",
        )
        base.pop("Enrollment")
    elif "Enrollment" in base:
        require(
            base.pop("Enrollment") == {"Pool": cfg["pool"]}, "controller pool differs"
        )
    enroll.validate_config(base)
    require(
        set(cfg)
        == {
            "account",
            "tailnet",
            "domain",
            "image",
            "monthly_cap_usd",
            "worker_exchange_monthly_usd",
            "controller_generation",
            "controller_instance",
            "pool",
        },
        "unexpected provisioner policy",
    )
    require(
        cfg["account"] == pilot.ACCOUNT
        and cfg["tailnet"] == base["Tailnet"]
        and all(s["Login"].split("@")[-1] == cfg["domain"] for s in base["Seats"])
        and re.fullmatch(r"ami-[a-f0-9]{17}", cfg["image"])
        and re.fullmatch(r"[a-z0-9][a-z0-9-]{0,23}", cfg["controller_generation"])
        and re.fullmatch(r"i-[a-f0-9]{17}", cfg["controller_instance"]),
        "unexpected deployment identity",
    )
    pool = cfg["pool"]
    require(
        isinstance(pool, list)
        and pool
        and len(base["Seats"]) + len(pool) <= limits.seats,
        "capacity",
    )
    slots = base["Seats"] + pool
    for item in pool:
        require(
            set(item) == {"Slot", "Generation", "IP"}
            and all(
                re.fullmatch(r"[a-z0-9][a-z0-9-]{0,23}", item[k])
                for k in ("Slot", "Generation")
            )
            and isinstance(item["IP"], str)
            and ipaddress.IPv4Address(item["IP"])
            in ipaddress.ip_network(pilot.PREFIX + ".128/26")
            and 132 <= ipaddress.IPv4Address(item["IP"]).packed[3] <= 190,
            "invalid allocation",
        )
    for key in ("Slot", "IP"):
        require(len({s[key] for s in slots}) == len(slots), "duplicate allocation")
    require(
        len({s["Slot"] + "-" + s["Generation"] for s in slots}) == len(slots),
        "duplicate stack",
    )
    rate = max(
        [costs.PROFILE["standard"]] + [costs.PROFILE[s["Size"]] for s in base["Seats"]]
    )
    retained = retained_instances()
    if enroll.TEAM:
        # The isolated seat, if still present, shares the team VPC.
        # An older standalone pilot has its own NAT, guard and controller.
        in_vpc = len(slots) + int(ISOLATED_INSTANCE in retained)
        reserve = math.ceil(
            costs.estimate(in_vpc, 744, throughput=125, retained=int(ISOLATED_INSTANCE in retained))
            + (costs.estimate(1, 744, throughput=250, retained=1) if ORIGINAL_INSTANCE in retained else 0)
        )
    elif pilot.isolated():
        reserve = math.ceil(costs.estimate(1, 744, rate=rate, throughput=125) + 2)
    else:
        reserve = math.ceil(
            costs.estimate(len(slots), 744, rate=rate, throughput=500) + 2
        )
    if not enroll.TEAM and ORIGINAL_INSTANCE is not None and (
        pilot.isolated() or limits.monthly_usd > Limits.monthly_usd
    ):
        reserve += math.ceil(costs.estimate(1, 744, throughput=250, retained=1) + 2)
    cap = cfg["monthly_cap_usd"]
    overhead = cfg["worker_exchange_monthly_usd"]
    require(
        type(cap) is int
        and type(overhead) is int
        and overhead >= (65 if enroll.TEAM else 15 if pilot.isolated() else 1)
        and reserve + overhead <= cap <= limits.monthly_usd,
        "monthly capacity exceeds budget",
    )
    return cfg, base


def validate_request(req, approval, cfg, existing):
    require(
        isinstance(req, dict)
        and set(req) == {"seat", "device", "tailnet"}
        and req["tailnet"] == cfg["tailnet"],
        "bad reservation",
    )
    seat, dev = req["seat"], req["device"]
    enroll.validate_owner(seat)
    require(
        approval.items() <= seat.items()
        and seat["Size"] == "standard"
        and re.fullmatch("[0-9a-f]{32}", seat["Owner"])
        and seat["Login"].split("@")[-1] == cfg["domain"]
        and isinstance(dev, dict)
        and set(dev) == {"client_cert_pem", "ssh_public_key"},
        "unapproved assignment",
    )
    fp = enroll.fingerprint(enroll.device_pin(dev["client_cert_pem"]))
    for old in existing:
        require(
            all(old[k] != seat[k] for k in ("Slot", "IP", "Owner", "UserID", "Node"))
            and old["Login"].casefold() != seat["Login"].casefold()
            and old["DeviceSHA256"] != fp,
            "identity already assigned",
        )


def aws():
    require(
        pilot.connect("sts").get_caller_identity()["Account"] == pilot.ACCOUNT,
        "wrong AWS account",
    )
    pilot.ec2 = pilot.connect("ec2")
    pilot.cf = pilot.connect("cloudformation")
    if not enroll.TEAM:
        pilot.sm = pilot.connect("secretsmanager")


def verified_controller(seats, cfg):
    st, host = pilot.verify_controller(
        seats, cfg["controller_generation"], cfg["controller_instance"]
    )
    pilot.verify_protection(host)
    require(
        st["StackStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE"),
        "failed controller update",
    )
    return st


def settled(name):
    st = pilot.stack(name)
    if st["StackStatus"] == "CREATE_IN_PROGRESS":
        return pilot.wait(st["StackId"], "CREATE")
    if st["StackStatus"].startswith("UPDATE_") and st["StackStatus"].endswith(
        "_IN_PROGRESS"
    ):
        return pilot.wait(st["StackId"], "UPDATE", settling=True)
    return st


def team_progress(work, stage):
    # A durable start timestamp gives useful elapsed times across restarts.
    elapsed = max(0, int(time.time() - (work / "reservation").stat().st_mtime))
    print("Team launch", work.name.removeprefix("pending-"), stage, elapsed, "s", flush=True)


def check_deadline(work, phase, seconds):
    # Preserve wait budgets across polls and restarts. A stalled stack must
    # be reconciled before the next launch, never discarded or resubmitted.
    deadline = work / phase
    if not deadline.exists():
        publish(deadline, int(time.time()) + seconds)
        team_progress(work, "waiting for " + phase)
    if time.time() >= read_message(deadline):
        raise TimeoutError(f"timed out waiting for {phase}")


def marker_ready(work, instance, marker):
    if pilot.console_has(instance, marker):
        return True
    check_deadline(work, marker, 640)
    return False


def admit(work, cfg):
    seat = enroll.read_object(work / "seat.json")
    if enroll.TEAM:
        require(
            cfg["pool"] == enroll.TEAM_POOL
            and cfg["controller_generation"] == "teamc1",
            "unexpected team journal",
        )
        enroll.validate_owner({k: v for k, v in seat.items() if k != "DeviceSHA256"})
    secret = json.loads((work / "secret").read_bytes())
    # A timeout between CreateStack and receipt of its ID can be resolved
    # only by matching this launch's unique secret ARN and all seat fields.
    stack_id = work / "stack"
    name = f"{pilot.PROJECT}-{seat['Slot']}-{seat['Generation']}"
    stack_ref = json.loads(stack_id.read_bytes()) if stack_id.exists() else name
    asynchronous = enroll.TEAM and work.name != "pending"
    if asynchronous:
        st = pilot.stack(stack_ref)
        if st["StackStatus"].endswith("_IN_PROGRESS"):
            phase = st["StackStatus"].split("_", 1)[0]
            require(phase in ("CREATE", "UPDATE"), "unexpected stack operation")
            check_deadline(work, phase, 600)
            return None
    else:
        st = settled(stack_ref)
    current, params, host = pilot.check_generation(seat)
    require(
        st["StackId"] == current["StackId"]
        and st["StackName"] == name
        and params["Enrollment"] in ("open", "closed")
        and params["EnrollmentSecretArn"] == secret
        and params["ImageId"] == cfg["image"]
        and params["PerimeterStack"] == pilot.PERIMETER
        and params["RootThroughput"] == "125"
        and not params.get("RestoreSnapshot", "")
        and host["ImageId"] == cfg["image"]
        and host["InstanceType"] == "m6a.2xlarge",
        "unexpected guest stack",
    )
    if not stack_id.exists():
        publish(stack_id, st["StackId"])
    seat["Instance"] = host["InstanceId"]
    if params["Enrollment"] == "open":
        # A normal pending poll is the sole case where we may leave the
        # grant open. Any error, timeout or interruption initiates closure.
        waiting = False
        try:
            if asynchronous:
                waiting = not marker_ready(work, seat["Instance"], "MISO_ENROLLED")
            else:
                pilot.check_console(seat["Instance"], "MISO_ENROLLED")
        finally:
            if not waiting:
                pilot.close(
                    st,
                    urls=pilot.team_templates(work.parent, seat["Slot"]),
                    Enrollment="closed",
                    **({"defer_wait": True} if asynchronous else {}),
                )
        if asynchronous:
            if not waiting:
                team_progress(work, "grant closure submitted")
            return None  # wait for CloudFormation to confirm the update
    if asynchronous:
        if not marker_ready(work, seat["Instance"], "MISO_SSH_ADMITTED"):
            return None
    else:
        pilot.check_console(seat["Instance"], "MISO_SSH_ADMITTED")
    pilot.verify_guest(seat)
    return seat


def reconcile(root, requests, ready, work, cfg, base):
    original = enroll.read_object(work / "reservation")
    # Complete grant closure for the original pending stack before
    # considering any drift in user-facing requests or worker policy.
    if pilot.isolated():
        require(
            original["policy"]["pool"] == [enroll.FIRST_SLOT]
            and original["policy"]["controller_generation"] == "misoc1",
            "unexpected isolated journal",
        )
        # A device may expire before cleanup. Check the assignment only
        # here, then recheck all credentials after the grant is closed.
        enroll.validate_owner(original["request"]["seat"])
        require(
            original["request"]["seat"].items()
            <= enroll.read_object(work / "seat.json").items(),
            "isolated journal mismatch",
        )
    seat = admit(work, original["policy"])
    if seat is None:
        return
    require(
        original["policy"] == cfg
        and original["base"] == base
        and original["pins"] == enroll.read_object(root / "controller-pins.json")
        and original["request"] == read_message(requests / (seat["Slot"] + ".json")),
        "operator or enrollment changed during provisioning",
    )
    receipt = ready / (seat["Slot"] + ".json")
    current = base["Seats"].copy()
    # A laptop may disconnect and return after a later slot has launched.
    # Both lists must match the order reconstructed on the next worker pass.
    enrolled = current.copy()
    for item in cfg["pool"]:
        path = ready / (item["Slot"] + ".json")
        if path == receipt:
            enrolled.append(seat)
        elif path.exists():
            prior = enroll.read_object(path)["seat"]
            require(item.items() <= prior.items(), "unexpected ready assignment")
            current.append(prior)
            enrolled.append(prior)
    (approval,) = [item for item in cfg["pool"] if item["Slot"] == seat["Slot"]]
    validate_request(original["request"], approval, cfg, current)
    require(original["request"]["seat"].items() <= seat.items(), "journal mismatch")
    enroll.validate_config(dict(base, Seats=enrolled))
    if not enroll.TEAM:
        st = settled(pilot.CONTROLLER)
        actual = {p["ParameterKey"]: p["ParameterValue"] for p in st["Parameters"]}[
            "InstanceArns"
        ]
        # Recover from an interrupted allowlist update without adding a second
        # instance or touching any independently changed grant.
        if actual == enroll.seat_arns(current):
            controller = verified_controller(current, cfg)
            pilot.close(controller, InstanceArns=pilot.guest_arns(enrolled))
    verified_controller(enrolled, cfg)
    result = {
        "seat": seat,
        "ssh_host_public_key": enroll.read_object(work / "client.json")[
            "ssh_host_public_key"
        ],
        "guest_cert_pem": (work / "guest.crt").read_text(),
    }
    if receipt.exists():
        require(result == enroll.read_object(receipt), "conflicting receipt")
    else:
        publish(receipt, result, shared=True)
    if enroll.TEAM and work.name != "pending":
        team_progress(work, "verified")
    # A failure after publishing rechecks the exact stack and receipt. Never
    # create another generation for the same request.
    os.rename(work, root / "finished")
    sync_dir(root)
    shutil.rmtree(root / "finished")


@contextmanager
def report_failure(ready, slot):
    # A failed request must not cancel all other authenticated clients.
    try:
        yield
    except Exception:
        if not (ready / (slot + ".json")).exists():
            publish(
                ready / (slot + ".error"), int(time.time()), shared=True, replace=True
            )
        raise


def advance_pending(root, requests, ready, cfg, base):
    """Poll each team journal once, even if another slot failed."""
    journals = {item["Slot"]: root / ("pending-" + item["Slot"]) for item in cfg["pool"]}
    pending = set(root.glob("pending-*"))
    if not pending:
        return {}
    aws()
    errors = []
    for slot, work in journals.items():
        if work not in pending:
            continue
        try:
            with report_failure(ready, slot):
                require(
                    enroll.read_object(work / "seat.json")["Slot"] == slot,
                    "pending slot mismatch",
                )
                reconcile(root, requests, ready, work, cfg, base)
        except Exception as exc:
            # A failed pass must not starve grant closure on another stack.
            errors.append(exc)
    if errors:
        raise errors[0]
    require(
        pending <= set(journals.values()) and len(pending) <= TEAM_PARALLELISM,
        "unexpected pending inventory",
    )
    return {slot: path for slot, path in journals.items() if path.exists()}


def pending_assignments(pending, requests, cfg, base, pins, existing):
    """Reserve identities before EC2 can expose a new instance in inventory."""
    reserved = {}
    for slot, work in pending.items():
        record = enroll.read_object(work / "reservation")
        seat = enroll.read_object(work / "seat.json")
        request = read_message(requests / (slot + ".json"))
        approval = next(item for item in cfg["pool"] if item["Slot"] == slot)
        validate_request(request, approval, cfg, existing + list(reserved.values()))
        require(
            record == {"request": request, "policy": cfg, "base": base, "pins": pins}
            and request["seat"].items() <= seat.items()
            and seat["DeviceSHA256"] == enroll.fingerprint(
                enroll.device_pin(request["device"]["client_cert_pem"])
            ),
            "pending assignment changed",
        )
        reserved[read_message(work / "stack")] = seat
    require(len(reserved) == len(pending), "duplicate pending stack")
    return reserved


def stable_inventory(hosts, reserved, cfg):
    # During CREATE the stack can have no instance yet. Allow at most one
    # host matching the exact submitted stack and slot. No wildcard exclusions.
    remaining = reserved.copy()
    stable = []
    for host in hosts:
        tags = {t["Key"]: t["Value"] for t in host["Tags"]}
        seat = remaining.pop(tags.get("aws:cloudformation:stack-id"), None)
        if seat is None:
            stable.append(host)
            continue
        require(
            tags.get("Project") == pilot.PROJECT
            and tags.get("MisoWorkstation") == "managed"
            and all(
                tags.get("Miso" + k) == seat[k] for k in ("Owner", "Slot", "Generation")
            )
            and host["PrivateIpAddress"] == seat["IP"]
            and not host.get("PublicIpAddress")
            and host["ImageId"] == cfg["image"]
            and host["InstanceType"] == "m6a.2xlarge",
            "unexpected pending guest",
        )
    return stable


def provision(root, requests, ready, limits):
    cfg, base = policy(root, limits)
    work = root / "pending"
    if (root / "finished").exists():
        shutil.rmtree(root / "finished")
    if work.exists():
        # Complete a single-slot journal from the previous worker first.
        aws()
        reconcile(root, requests, ready, work, cfg, base)
        return
    pending = advance_pending(root, requests, ready, cfg, base) if enroll.TEAM else {}
    if any(not (work / "stack").exists() for work in pending.values()):
        # A lost CreateStack response is ambiguous until admit() has matched
        # the stack identity and secret. Never fail an unrelated caller for it.
        return
    require(
        {p.stem for p in requests.glob("*.json")}
        <= {item["Slot"] for item in cfg["pool"]},
        "unknown reservation slot",
    )
    existing = base["Seats"].copy()
    available = []
    for item in cfg["pool"]:
        slot = item["Slot"]
        receipt = ready / (slot + ".json")
        if receipt.exists():
            seat = enroll.read_object(receipt)["seat"]
            require(item.items() <= seat.items(), "unexpected ready assignment")
            existing.append(seat)
        elif slot not in pending and (requests / (slot + ".json")).exists() and fresh(
            requests / (slot + ".lease")
        ):
            available.append(item)
    if not available:
        return
    enroll.validate_config(dict(base, Seats=existing))
    available.sort(key=lambda a: fresh(ready / (a["Slot"] + ".error")))
    capacity = TEAM_PARALLELISM - len(pending) if enroll.TEAM else 1
    for item in available[:capacity]:
        slot = item["Slot"]
        if enroll.TEAM:
            work = root / ("pending-" + slot)
        with report_failure(ready, slot):
            launch(
                root, requests, ready, work, cfg, base, existing, item, limits, pending
            )
        pending[slot] = work


def launch(root, requests, ready, work, cfg, base, existing, item, limits, pending):
    slot = item["Slot"]
    path = requests / (slot + ".json")
    req = read_message(path)
    pins = enroll.read_object(root / "controller-pins.json")
    reserved = pending_assignments(pending, requests, cfg, base, pins, existing)
    validate_request(req, item, cfg, existing + list(reserved.values()))
    with tempfile.TemporaryDirectory(dir=root) as staging:
        stage = Path(staging)
        enroll.prepare(stage, req["seat"].copy(), req["device"], pins)
        publish(
            stage / "reservation",
            {"request": req, "policy": cfg, "base": base, "pins": pins},
        )
        aws()
        verified_controller(existing, cfg)
        for prior in existing:
            pilot.verify_guest(prior)

        def authorized():
            require(
                read_message(path) == req and fresh(requests / (slot + ".lease")),
                "authorization expired",
            )

        def checkpoint(key, value):
            if key == "inventory":
                if reserved:
                    value = stable_inventory(value, reserved, cfg)
                expected = [s["Instance"] for s in existing]
                pilots = retained_instances()
                require(
                    sorted(i["InstanceId"] for i in value)
                    == sorted(expected + list(pilots)),
                    "unexpected running or stopped capacity",
                )
                for host in value:
                    if host["InstanceId"] in pilots:
                        name, ip, throughput = pilots[host["InstanceId"]]
                        require(
                            host["InstanceType"] == "m6a.2xlarge"
                            and host["PrivateIpAddress"] == ip
                            and {
                                "MisoWorkstation": "managed",
                                "MisoSlot": name,
                                "MisoGeneration": "g1",
                            }.items()
                            <= {t["Key"]: t["Value"] for t in host["Tags"]}.items(),
                            "unexpected existing pilot inventory",
                        )
                        pilot.verify_disk_budget(host, throughput)
            elif key == "launch":
                authorized()
                for p in stage.iterdir():
                    with p.open("rb") as f:
                        os.fsync(f.fileno())
                sync_dir(stage)
                os.rename(stage, work)
                sync_dir(root)
            else:
                publish(work / key, value)
                if key == "stack" and enroll.TEAM:
                    team_progress(work, "stack submitted")
                if key in ("secret", "bound"):
                    # A slow secret write or IAM bind may outlive the caller.
                    authorized()

        pilot.deploy_guest(
            stage,
            req["seat"],
            cfg["image"],
            125,
            checkpoint=checkpoint,
            max_seats=limits.seats + len(retained_instances()),
            urls=pilot.team_templates(root, slot),
            **({"defer_wait": True} if enroll.TEAM else {}),
        )
    if not enroll.TEAM:
        reconcile(root, requests, ready, work, cfg, base)


def run(root, requests, ready, *, limits=Limits()):
    dirs = [d.resolve() for d in (root, requests, ready)]
    require(
        not any(
            a.is_relative_to(b)
            for i, a in enumerate(dirs)
            for j, b in enumerate(dirs)
            if i != j
        ),
        "overlapping directories",
    )
    for path in (root, requests, ready):
        st = path.lstat()
        require(
            stat.S_ISDIR(st.st_mode) and not st.st_mode & 0o027,
            "unsafe worker directory",
        )
        if path != requests:
            require(st.st_uid == os.geteuid(), "wrong directory owner")
    require(not root.stat().st_mode & 0o077, "worker state must be private")
    with (root / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        provision(root, requests, ready, limits)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--requests", type=Path, required=True)
    parser.add_argument("--ready", type=Path, required=True)
    parser.add_argument("--max-seats", type=int, default=Limits.seats)
    parser.add_argument("--max-monthly-usd", type=int, default=Limits.monthly_usd)
    args = parser.parse_args()
    os.umask(0o077)
    try:
        run(
            args.root,
            args.requests,
            args.ready,
            limits=Limits(args.max_seats, args.max_monthly_usd),
        )
    except Exception as exc:  # noqa: BLE001 - never print cloud errors containing credentials
        sys.exit(
            "Miso provisioning failed ("
            + type(exc).__name__
            + "). Check the private journal and operator policy."
        )
