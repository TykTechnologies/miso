"""Measure successful memory restoration separately from the EC2 state.
Only acts on the disposable benchmark stack. Emits aggregate JSON lines.
"""

import argparse
import json
import time
from pathlib import Path

from botocore.exceptions import (
    ClientError,
    ConnectionClosedError,
    EndpointConnectionError,
    ReadTimeoutError,
)
from synthetic import Synthetic, memory_targets, service

parser = argparse.ArgumentParser()
parser.add_argument("--cycles", type=int, default=10, choices=range(1, 21))
parser.add_argument("--cold", action="store_true")
parser.add_argument(
    "--services",
    action="store_true",
    help="Check Redis, PostgreSQL, Mongo and tmux on the pre-seeded trial",
)
parser.add_argument(
    "--stack", choices=("benchmark", "speed", "trial"), default="benchmark"
)
args = parser.parse_args()
b = Synthetic(stack_name=args.stack)
machine = b.describe()
if not machine["HibernationOptions"]["Configured"]:
    raise RuntimeError("hibernation disabled")
root = next(
    item["Ebs"]["VolumeId"]
    for item in machine["BlockDeviceMappings"]
    if item["DeviceName"] == machine["RootDeviceName"]
)
volume = b.ec2.describe_volumes(VolumeIds=[root])["Volumes"][0]
if not volume["Encrypted"]:
    raise RuntimeError("unencrypted")


def wait(target):
    end = time.monotonic() + 800
    while time.monotonic() < end:
        try:
            current = b.describe()["State"]["Name"]
        except (ConnectionClosedError, ReadTimeoutError, EndpointConnectionError):
            time.sleep(4)
            continue
        if current == target:
            return
        time.sleep(2)
    raise TimeoutError(target)


def check():
    return b.run(
        """cat /proc/sys/kernel/random/boot_id
if test -s /run/bench.ready; then
    pid=$(cat /run/bench.ready)
    kill -0 "$pid"
    awk '{print $1,$22}' /proc/$pid/stat
fi
awk '/MemTotal:/{total=$2} /MemAvailable:/{print int(100-100*$2/total)}' /proc/meminfo""",
        timeout=45,
    ).splitlines()


def start():
    t = time.monotonic()
    service("ec2", 1).start_instances(InstanceIds=[b.id])
    wait("running")
    running = time.monotonic() - t
    while time.monotonic() - t < 420:
        try:
            after = check()
            return after, round(running, 1), round(time.monotonic() - t, 1)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceId":
                raise
        except TimeoutError:
            pass
        time.sleep(2)
    raise TimeoutError("ssm readiness")


def load(target):
    # Fill blocks with independent pseudo-random bytes to avoid a trivial zero-page test.
    b.run(
        """systemctl stop miso-bench || true
rm -f /run/bench.ready
cat >/run/miso-bench.py <<'EOF'
import os, time, random
chunks=[]
def used():
    with open('/proc/meminfo') as f:
        values={line.split(':')[0]:int(line.split()[1]) for line in f}
    return 100-100*values['MemAvailable']/values['MemTotal']
while used()<TARGET:
    chunks.append(random.randbytes(64*1024*1024))
open('/run/bench.ready','w').write(str(os.getpid()))
time.sleep(10800)
EOF
systemd-run --collect --property=MemoryMax=85% --unit=miso-bench /usr/bin/python3 /run/miso-bench.py
for i in $(seq 360); do test ! -s /run/bench.ready || exit 0; sleep 1; done
exit 1""".replace("TARGET", str(target)),
        timeout=390,
    )


if machine["State"]["Name"] == "stopped":
    resumed, _, _ = start()
    print(json.dumps({"initial_canary": len(resumed) == 3}), flush=True)
hook = Path(__file__).with_name("benchmark-resume.sh").read_text()
b.run(
    "cat >/usr/lib/systemd/system-sleep/miso-validation <<'EOF'\n"
    + hook
    + "\nEOF\nchmod 755 /usr/lib/systemd/system-sleep/miso-validation"
)


def services(action):
    if args.stack != "trial":
        raise ValueError("service workloads only on the trial")
    test = Path(__file__).with_name("trial-workload.sh").read_text()
    return b.run(f"bash -s {action} <<'TASK'\n" + test + "\nTASK", 120)


if args.services:
    if args.cold:
        raise ValueError("cannot cold boot with services")
    services("verify")
last_seen = False
last = None
loads = memory_targets(args.stack, args.cycles, args.services)
for target in ([0] if args.cold else []) + loads:
    if target and last != target:
        load(target)
    last = target
    # Let the first resume fully drain systemd post-resume hooks before
    # initiating another cycle. Real workstations have a five-minute floor.
    if not args.services or last_seen:
        time.sleep(125)
    last_seen = True
    before = check()
    if target and len(before) != 3:
        raise RuntimeError("missing canary")
    b.describe()
    t = time.monotonic()
    service("ec2", 1).stop_instances(InstanceIds=[b.id], Hibernate=bool(target))
    wait("stopped")
    stopped = time.monotonic() - t
    after, running, ready = start()
    if args.services:
        services("verify")
    warm = after[:-1] == before[:-1] and len(after) == 3
    print(
        json.dumps(
            {
                "ami": machine["ImageId"],
                "throughput": volume["Throughput"],
                "ram_pct": int(before[-1]),
                "hibernate": bool(target),
                "services": args.services,
                "restored": warm,
                "stop_s": round(stopped, 1),
                "running_s": running,
                "ssm_s": ready,
                "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            }
        ),
        flush=True,
    )
    if bool(target) != warm:
        raise RuntimeError("unexpected restore result")
if args.services:
    services("finish")
b.run("systemctl stop miso-bench || true; rm -f /run/bench.ready /run/miso-bench.py")
b.describe()
service("ec2", 1).stop_instances(InstanceIds=[b.id])
