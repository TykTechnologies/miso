"""Stage and launch the Miso team stacks. See docs/team-operations.md."""

import argparse
import base64
import fcntl
import gzip
import hashlib
import io
import json
import os
import re
import secrets
import signal
import stat
import sys
import tarfile
import time
from pathlib import Path

import enroll
import pilot
import selfservice
import team_infra as infra
import team_templates as templates
from pilot import require
from team_worker import LIMITS, aws_code, unique

ROOT = Path(__file__).resolve().parents[1]
NAMES = {
    "roles": "miso-workstations-team-roles",
    "controller": "miso-workstations-controller-team",
    "worker": "miso-workstations-team-worker",
}
CLOSE = {
    "controller": {"Bootstrap": "closed", "OperatorDiagnostics": "disabled"},
    "worker": {"Install": "closed"},
}
CONFIG = ("config_json", "controller-pins.json", "provisioner.json", "templates.json")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def compact(obj):
    return json.dumps(obj, separators=(",", ":")).encode()


def read(path):
    require(path.is_file() and not path.is_symlink(), "expected a regular file")
    return path.read_bytes()


def load(path):
    return json.loads(read(path), object_pairs_hook=unique)


def pin(path, data):
    """Never replace a reviewed input, generated artifact or deployment receipt."""
    if path.exists():
        require(read(path) == data, f"changed {path.name}")
    else:
        with path.open("xb") as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        selfservice.sync_dir(path.parent)


def checked(path, expected):
    raw = read(path)
    require(digest(raw) == expected, f"digest mismatch for {path.name}")
    return raw


def private(path):
    info = path.lstat()
    require(
        stat.S_ISDIR(info.st_mode)
        and info.st_uid == os.geteuid()
        and not info.st_mode & 0o077
        and not path.resolve().is_relative_to(ROOT),
        "use a private deployment directory outside the checkout",
    )


def inventory(root):
    spec = load(root / "inventory.json")
    patterns = {
        "vpc": "vpc-[0-9a-f]{17}",
        "subnet": "subnet-[0-9a-f]{17}",
        "bucket": "miso-workstations-team-network-exchange-[a-z0-9-]+",
        "base_image": "ami-[a-f0-9]{17}",
        "guest_image": "ami-[a-f0-9]{17}",
        "controller_sha256": "[0-9a-f]{64}",
        "vendor_sha256": "[0-9a-f]{64}",
        **{key: "sg-[0-9a-f]{17}" for key in ("relay_group", "guest_group", "worker_group")},
    }
    require(
        spec.keys() == patterns.keys() | {"tailnet", "worker_exchange_monthly_usd"}
        and all(re.fullmatch(pattern, spec[key]) for key, pattern in patterns.items())
        and len({spec[k] for k in ("relay_group", "guest_group", "worker_group")}) == 3,
        "unexpected deployment inventory",
    )
    return spec


def identity(cfg, spec, expected):
    pins = json.loads(checked(cfg / "controller-pins.json", expected), object_pairs_hook=unique)
    relay = load(cfg / "relay.json")
    require(
        set(pins) == {"front", "relay"} and relay.get("guest_ca_pem") == "", "invalid public pins"
    )
    require(
        set(relay)
        == {
            "server_cert_pem",
            "client_cert_pem",
            "server_key_pem",
            "client_key_pem",
            "guest_ca_pem",
        },
        "unexpected bootstrap material",
    )
    for name, label, peer, usage in (
        ("front", "server", "controller", enroll.Usage.SERVER_AUTH),
        ("relay", "client", "relay", enroll.Usage.CLIENT_AUTH),
    ):
        cert = enroll.enrollment_pin(pins[name], peer + ".internal", usage, 180)
        key = enroll.fmt.load_pem_private_key(
            base64.b64decode(relay[label + "_key_pem"], validate=True), None
        )
        require(
            enroll.encode(pins[name].encode()) == relay[label + "_cert_pem"]
            and cert.public_key() == key.public_key(),
            "controller pin mismatch",
        )
    config = {
        "ControllerIP": enroll.controller_ip(),
        "Seats": [],
        "Tailnet": spec["tailnet"],
        "Enrollment": {"Pool": enroll.TEAM_POOL},
    }
    enroll.validate_config(config)
    pin(cfg / "config_json", compact(config))
    return dict(relay, config_json=enroll.encode(compact(config)))


def bundle(root, spec, instance):
    cfg = root / "config"
    policy = {
        "account": pilot.ACCOUNT,
        "domain": "example.org",
        "tailnet": spec["tailnet"],
        "controller_generation": "teamc1",
        "controller_instance": instance,
        "image": spec["guest_image"],
        "monthly_cap_usd": LIMITS.monthly_usd,
        "worker_exchange_monthly_usd": spec["worker_exchange_monthly_usd"],
        "pool": enroll.TEAM_POOL,
    }
    pin(cfg / "provisioner.json", compact(policy))
    selfservice.policy(cfg, LIMITS)
    files = {
        f"tools/{n}.py": read(ROOT / "tools" / f"{n}.py")
        for n in (
            "team_worker",
            "pilot",
            "selfservice",
            "enroll",
            "team_templates",
            "team_infra",
            "costs",
        )
    }
    files["infra/aws/immutable.json"] = read(ROOT / "infra/aws/immutable.json")
    for name in CONFIG:
        files["config/" + name] = read(cfg / name)
    for name in ("miso-worker.service", "install-worker.sh"):
        files[name] = read(ROOT / "packaging/enrollment" / name)
    # Never extract dependencies on the operator host. Reject links, duplicated
    # names and paths that could overwrite the reviewed code or configuration.
    vendor = checked(root / "vendor.tgz", spec["vendor_sha256"])
    with tarfile.open(fileobj=io.BytesIO(vendor), mode="r:gz") as archive:
        for item in archive:
            path = Path(item.name)
            require(
                path.parts
                and path.parts[0] == "vendor"
                and ".." not in path.parts
                and str(path) == item.name,
                "invalid dependency path",
            )
            if item.isdir():
                continue
            require(item.isfile() and item.name not in files, "invalid dependency")
            files[item.name] = archive.extractfile(item).read()
    for package in ("boto3", "botocore", "yaml", "cryptography"):
        require(f"vendor/{package}/__init__.py" in files, "incomplete dependency archive")
    target = io.BytesIO()
    with (
        gzip.GzipFile(fileobj=target, mode="wb", mtime=0) as zipped,
        tarfile.open(fileobj=zipped, mode="w") as output,
    ):
        for name, data in sorted(files.items()):
            info = tarfile.TarInfo(name)
            info.size, info.mode = len(data), 0o600
            output.addfile(info, io.BytesIO(data))
    return target.getvalue()


def plan(root, spec, instance, pin_sha):
    cfg = root / "config"
    private(cfg)
    relay = identity(cfg, spec, pin_sha)
    if instance:
        require((root / "plan.json").is_file(), "missing original controller plan")
    objects = {}
    review = root / "templates"
    review.mkdir(mode=0o700, exist_ok=True)
    private(review)

    def template(doc):
        raw = compact(doc)
        key = f"team/templates/{digest(raw)}.json"
        pin(review / (digest(raw) + ".json"), raw)
        objects[key] = raw
        return f"https://{spec['bucket']}.s3.{pilot.REGION}.amazonaws.com/{key}"

    urls = {
        slot: {
            phase: template(
                templates.render(
                    slot,
                    spec["guest_image"],
                    templates.guest_boundary_arn(slot),
                    closed=phase == "close",
                )
            )
            for phase in ("create", "close")
        }
        for slot in templates.SLOTS
    }
    pin(cfg / "templates.json", compact(urls))
    roles = infra.permissions(
        spec["bucket"], spec["subnet"], spec["guest_group"], spec["guest_image"], urls
    )
    docs = {"roles": roles, "controller": infra.controller(spec["bucket"])}
    roles_url = template(roles)
    archive = checked(root / "controller.tgz", spec["controller_sha256"])
    expected = {
        "miso-controller",
        "install.sh",
        "hibernation.yaml",
        "team-exchange.py",
        "team-exchange.service",
    }
    optional = {"pilot-exchange.py", "pilot-exchange.service"}
    with tarfile.open(fileobj=io.BytesIO(archive), mode="r:gz") as tar:
        seen = set()
        for item in tar:
            require(
                item.isfile() and item.name in expected | optional and item.name not in seen,
                "unexpected controller archive entry",
            )
            seen.add(item.name)
            if item.name != "miso-controller":
                require(
                    tar.extractfile(item).read() == read(ROOT / "packaging/controller" / item.name),
                    "controller package source mismatch",
                )
        require(expected <= seen, "incomplete controller package")
    objects[f"controller/{digest(archive)}.tar.gz"] = archive
    if instance:
        worker = bundle(root, spec, instance)
        pin(root / "worker.tgz", worker)
        objects[f"team/worker/{digest(worker)}.tgz"] = worker
        docs["worker"] = infra.worker(
            spec["bucket"], spec["worker_group"], spec["base_image"], digest(worker)
        )
    for name, doc in docs.items():
        pin(root / f"{name}.json", compact(doc))
    manifest = {
        "inventory": spec,
        "pins": pin_sha,
        "controller_instance": instance,
        "templates": {k: digest(compact(v)) for k, v in docs.items()},
        "objects": sorted(objects),
    }
    if instance:
        original = load(root / "plan.json")
        require(
            original["inventory"] == spec and original["pins"] == pin_sha,
            "controller inventory changed",
        )
    raw = compact(manifest)
    pin(root / ("worker-plan.json" if instance else "plan.json"), raw)
    return digest(raw), docs, objects, roles_url, relay


def preflight(spec):
    selfservice.aws()
    network = pilot.team_network()
    for name, expected in (
        ("BucketName", "bucket"),
        ("SecurityGroupId", "guest_group"),
        ("RelaySecurityGroupId", "relay_group"),
        ("WorkerSecurityGroupId", "worker_group"),
    ):
        require(network[name] == spec[expected], "team network drift")
    for stack, field, key in (
        (pilot.FOUNDATION, "VpcId", "vpc"),
        (pilot.PERIMETER, "SubnetId", "subnet"),
    ):
        st = pilot.stack(stack)
        require(
            st["StackStatus"] in ("CREATE_COMPLETE", "UPDATE_COMPLETE")
            and pilot.outputs(st)[field] == spec[key],
            "unexpected network stack",
        )
    pilot.controller_image(spec["base_image"])
    (image,) = pilot.ec2.describe_images(Owners=["self"], ImageIds=[spec["guest_image"]])["Images"]
    tags = {t["Key"]: t["Value"] for t in image["Tags"]}
    require(
        image["ImageId"] == spec["guest_image"]
        and image["State"] == "available"
        and not image["Public"]
        and tags["MisoWorkstation"] == "image"
        and tags["MisoImageState"] == "tested",
        "unapproved guest image",
    )


def publish(bucket, objects, prefix):
    s3 = pilot.connect("s3")
    for key, data in objects.items():
        args = {"Bucket": bucket, "Key": key, "ExpectedBucketOwner": pilot.ACCOUNT}
        if key.startswith(prefix):
            try:
                s3.put_object(**args, IfNoneMatch="*", Body=data)
            except Exception as exc:
                if aws_code(exc) not in ("PreconditionFailed", "412"):
                    raise
        elif prefix != "team/worker/" or not key.startswith("team/templates/"):
            continue
        # Verify every template again immediately before enabling the worker.
        with s3.get_object(**args)["Body"] as stream:
            require(stream.read(len(data) + 1) == data, "S3 readback mismatch")


def params(stack):
    return {item["ParameterKey"]: item["ParameterValue"] for item in stack.get("Parameters", [])}


def bound_stack(root, name):
    # Only a stack carrying this invocation's random ownership token is eligible
    # for recovery after an interrupted CreateStack response.
    record = load(root / f"{name}.request")
    receipt = root / f"{name}.id"
    stack_id = read(receipt).decode() if receipt.exists() else NAMES[name]
    stack = selfservice.settled(stack_id)
    require(
        stack["StackName"] == NAMES[name]
        and stack["EnableTerminationProtection"]
        and stack["StackStatus"]
        in ("CREATE_COMPLETE", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE")
        and record["tags"].items() <= {t["Key"]: t["Value"] for t in stack["Tags"]}.items()
        and set(record["tags"]) == {"Project", "MisoDeployment"}
        and record["tags"]["Project"] == pilot.PROJECT
        and re.fullmatch("[a-f0-9]{32}", record["tags"]["MisoDeployment"]),
        "stack ownership mismatch",
    )
    pin(receipt, stack["StackId"].encode())
    body = pilot.cf.get_template(StackName=stack["StackId"], TemplateStage="Original")[
        "TemplateBody"
    ]
    if isinstance(body, str):
        body = json.loads(body, object_pairs_hook=unique)
    require(
        body == json.loads(checked(root / f"{name}.json", record["template"])), "template drift"
    )
    current = params(stack)
    initial = record["params"]
    require(
        current.keys() == initial.keys()
        and all(
            current[k] == value or CLOSE.get(name, {}).get(k) == current[k]
            for k, value in initial.items()
        ),
        "unexpected stack parameters",
    )
    return stack


def close(root, name, *, bootstrap_only=False):
    stack = bound_stack(root, name)
    target = {"Bootstrap": "closed"} if bootstrap_only else CLOSE[name]
    values = params(stack)
    require(target.keys() <= values.keys(), "missing closure parameters")
    if not target.items() <= values.items():
        pilot.cf.update_stack(
            StackName=stack["StackId"],
            UsePreviousTemplate=True,
            Capabilities=["CAPABILITY_NAMED_IAM"],
            Parameters=[
                {"ParameterKey": k, "ParameterValue": target[k]}
                if k in target
                else {"ParameterKey": k, "UsePreviousValue": True}
                for k in values
            ],
        )
        pilot.wait(stack["StackId"], "UPDATE")
        stack = bound_stack(root, name)
    require(target.items() <= params(stack).items(), "grant closure not confirmed")
    print(name, "closed", *target, flush=True)
    if bootstrap_only:
        return
    instance = pilot.outputs(stack)["InstanceId"]
    if name == "controller":
        _, host = pilot.verify_controller([], "teamc1", instance, stack["StackId"])
        pilot.verify_protection(host)
    else:
        roles = bound_stack(root, "roles")
        role = pilot.outputs(roles)["WorkerRoleArn"]
        doc = load(root / "roles.json")["Resources"]["WorkerRole"]["Properties"]
        pilot.verify_role(role, "Miso", doc["Policies"][0]["PolicyDocument"])
        pilot.verify_offline(instance)


def launch(root, name, spec, docs, objects, roles_url, relay, instance, window):
    request = root / f"{name}.request"
    if request.exists():
        if name in CLOSE:
            close(root, name)
        else:
            bound_stack(root, name)
        print("Rechecked existing deployment. No new launch.")
        return
    if name != "roles":
        bound_stack(root, "roles")
    if name == "worker":
        controller = bound_stack(root, "controller")
        require(pilot.outputs(controller)["InstanceId"] == instance, "controller ID mismatch")
        require(CLOSE["controller"].items() <= params(controller).items(), "controller grants open")
        _, host = pilot.verify_controller([], "teamc1", instance, controller["StackId"])
        pilot.verify_protection(host)
    publish(
        spec["bucket"],
        objects,
        {"roles": "team/templates/", "controller": "controller/", "worker": "team/worker/"}[name],
    )
    values = {}
    if name == "controller":
        checkpoint = root / "controller.secret-request"
        require(not checkpoint.exists(), "inspect the previous bootstrap secret request")
        pin(
            checkpoint,
            compact({"controller": spec["controller_sha256"], "token": secrets.token_hex(32)}),
        )
        secret = pilot.connect("secretsmanager").create_secret(
            ClientRequestToken=load(checkpoint)["token"],
            Name=f"{pilot.PROJECT}/controller/teamc1/bootstrap",
            Tags=pilot.tags(
                {"Project": pilot.PROJECT, "MisoSlot": "controller", "MisoGeneration": "teamc1"}
            ),
            SecretString=compact(relay).decode(),
        )
        enabled = "enabled" if window else "disabled"
        values = {
            "PerimeterStack": pilot.PERIMETER,
            "Generation": "teamc1",
            "ImageId": spec["base_image"],
            "BucketName": spec["bucket"],
            "ControllerSHA256": spec["controller_sha256"],
            "Bootstrap": "open",
            "InstanceArns": "none",
            "InstallOperatorAgent": enabled,
            "OperatorDiagnostics": enabled,
            "EnrollmentSecretArn": secret["ARN"],
        }
    if name == "worker":
        values = {"Install": "open"}
    tags = {"Project": pilot.PROJECT, "MisoDeployment": secrets.token_hex(16)}
    raw = compact(docs[name])
    pin(request, compact({"params": values, "tags": tags, "template": digest(raw)}))
    source = {"TemplateURL": roles_url} if name == "roles" else {"TemplateBody": raw.decode()}
    try:
        result = pilot.cf.create_stack(
            StackName=NAMES[name],
            Tags=pilot.tags(tags),
            ClientRequestToken=tags["MisoDeployment"],
            EnableTerminationProtection=True,
            Capabilities=["CAPABILITY_NAMED_IAM"],
            Parameters=[{"ParameterKey": k, "ParameterValue": v} for k, v in values.items()],
            **source,
        )
        pin(root / f"{name}.id", result["StackId"].encode())
        stack = bound_stack(root, name)
        if name == "roles":
            return
        host = pilot.outputs(stack)["InstanceId"]
        print("Created", name, host, flush=True)
        marker = (
            "MISO_CONTROLLER_INSTALLED " + spec["controller_sha256"]
            if name == "controller"
            else "MISO_WORKER_ACTIVE"
        )
        pilot.check_console(host, marker)
        if window:
            if name == "controller":
                close(root, name, bootstrap_only=True)
            print(
                "Mask the operator agent before the window closes in",
                window,
                "seconds.",
                flush=True,
            )
            time.sleep(window)
    finally:
        if name in CLOSE:
            try:
                close(root, name)
            except (Exception, KeyboardInterrupt):
                print(
                    "Cleanup unconfirmed. Inspect the journal and run close-" + name + ".",
                    file=sys.stderr,
                )
                raise


def run(args):
    root = args.state
    cfg = root / "config"
    name = args.command
    if name.startswith("close-"):
        selfservice.aws()
        close(root, name.removeprefix("close-"))
        return
    spec = inventory(root)
    if name == "init":
        cfg.mkdir(mode=0o700)
        enroll.prepare_controller(cfg)
        print("Public pins SHA-256", digest(read(cfg / "controller-pins.json")))
        return
    require(args.pins_sha256, "provide --pins-sha256")
    if name in ("worker", "worker-plan"):
        require(
            args.controller_instance and re.fullmatch("i-[0-9a-f]{17}", args.controller_instance),
            "provide --controller-instance",
        )
    else:
        require(not args.controller_instance, "unexpected controller ID")
    sha, docs, objects, url, relay = plan(root, spec, args.controller_instance, args.pins_sha256)
    if name in ("plan", "worker-plan"):
        print(name, "SHA-256", sha)
        if args.controller_instance:
            print("Worker SHA-256", digest(read(root / "worker.tgz")))
        return
    require(args.apply_sha256 == sha, "review the plan before applying")
    if name == "worker":
        checked(root / "worker.tgz", args.worker_sha256)
    preflight(spec)
    launch(
        root,
        name,
        spec,
        docs,
        objects,
        url,
        relay,
        args.controller_instance,
        args.diagnostic_seconds,
    )


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""Local stages
  init          Create controller credentials once in the private state directory.
  plan          Render and pin the controller, roles and guest templates for review.
  worker-plan   Render and pin the worker after verifying the controller instance ID.

AWS changes (billable)
  roles         Publish reviewed templates and create per-slot IAM roles.
  controller    Create the controller and close its temporary grants.
  worker        Start the provisioning service and close its installation grants.
  close-controller, close-worker
                Recover temporary grant closure from a matching local journal.

Run init, plan, roles, controller, worker-plan and worker in order.
Review each digest before applying it. Never commit the state directory.""",
    )
    parser.add_argument(
        "command",
        choices=[
            "init",
            "plan",
            "roles",
            "controller",
            "worker-plan",
            "worker",
            "close-controller",
            "close-worker",
        ],
    )
    parser.add_argument(
        "--state", required=True, type=Path,
        help="Private operator directory containing inventory.json, outside the checkout.",
    )
    parser.add_argument(
        "--pins-sha256", help="Reviewed controller-pins.json digest for all plan and apply stages."
    )
    parser.add_argument(
        "--apply-sha256", help="Reviewed plan.json digest for roles/controller or worker-plan.json digest for worker."
    )
    parser.add_argument(
        "--controller-instance", help="Verified EC2 instance ID, required for worker-plan and worker."
    )
    parser.add_argument(
        "--worker-sha256", help="Reviewed worker.tgz digest, required to install the worker."
    )
    parser.add_argument(
        "--diagnostic-seconds", type=int, default=0,
        help="Additional operator window for controller or worker setup (0–900, default 0).",
    )
    args = parser.parse_args()
    if not 0 <= args.diagnostic_seconds <= 900 or (
        args.diagnostic_seconds and args.command not in CLOSE
    ):
        parser.error("diagnostics require a controller or worker launch and at most 900 seconds")
    if args.command in ("roles", "controller", "worker") and not args.apply_sha256:
        parser.error("this stage requires --apply-sha256")
    if args.command == "worker" and not args.worker_sha256:
        parser.error("worker requires --worker-sha256")
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    os.umask(0o077)
    private(args.state)
    with (args.state / ".lock").open("a") as lock, selfservice.team():
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        run(args)


if __name__ == "__main__":
    try:
        main()
    except (Exception, KeyboardInterrupt) as exc:  # noqa: BLE001 - redact SDK payloads
        # Never print raw SDK errors or bootstrap data.
        sys.exit(
            f"Deployment stopped ({type(exc).__name__} {aws_code(exc)}). Check the private state and grant closure."
        )
