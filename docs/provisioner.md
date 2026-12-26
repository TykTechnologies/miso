# Operating the Miso enrollment worker

**For operators of a manually managed controller with a POSIX exchange.** For a new AWS team, follow [organization setup](organization.md) and [the S3 worker deployment](team-operations.md). That launcher installs its own worker. Skip the service units and capacity examples on this page for S3 deployments.

The controller authenticates the Tailscale peer. A separate worker turns an approved reservation into one standard workstation. The guest has no Tailscale identity. Existing workstations keep their own keys, generation and storage.

## Trust boundary

Run one worker in a separate, approved provisioning environment with its own short-lived AWS role. Keep the controller's EC2 role unchanged. It can wake only the listed instances. Never give the controller, guests or clients access to worker state, instance credentials, deployment tooling or IAM management.

The worker reuses [pilot.py](../tools/pilot.py) for CloudFormation, Secrets Manager, guest verification, controller checks and IAM verification. Scope the worker role to the reviewed stack names, role paths, images, region, enrollment-secret paths and permitted stack operations. The worker needs permission to create a fresh guest stack and its bootstrap secret, close enrollment, and update the controller's exact wake list. It needs read access for the existing STS, EC2, CloudFormation, IAM and SSM checks. There is no need to read the secret value, delete a stack, transfer a disk, or grant arbitrary starts. Review the CloudFormation execution permissions separately.

Use a durable, authenticated file exchange supporting POSIX locks, hard links, atomic rename and fsync. Mount only the two exchange directories across this boundary. Ensure both sides agree on numeric user and group ownership. Use an isolated group for these two services only.

| Directory | Writer | Reader | Mode |
| --- | --- | --- | --- |
| `/var/lib/miso-enrollment/requests` | Controller | Worker | 2750 |
| `/var/lib/miso-enrollment/ready` | Worker | Controller | 2750 |
| `/var/lib/miso-provisioner` | Worker | Worker only | 0700 |

Each writer owns its directory. Mount the other service's directory read-only. Requests and results have mode 0640. Keep the worker's own directory on encrypted, persistent private storage. It temporarily holds guest private keys. Never include it in the exchange, Git, build artifacts or telemetry.

## Configure

Use the reviewed deployment build. This repository's reference AWS account and domain are examples. The policy cannot override a build configured for another account or domain. This worker extends an existing controller with at least one verified workstation. It does not bootstrap the controller.

Place these three operator-verified files under `/var/lib/miso-provisioner`.

* `config_json` contains the existing fixed seats in exact CloudFormation wake-list order, controller IP and stable tailnet ID. If it includes `Enrollment`, its `Pool` must match the worker's pool.
* `controller-pins.json` contains the controller's public `front` and `relay` PEM certificates from initial enrollment. Verify both pins independently.
* `provisioner.json` contains the reviewed policy. Replace the illustrative values below. The pool contains only new, unique generations and addresses. Keep each entry for the entire life of its reservation.

```json
{
  "account": "123456789012",
  "domain": "example.org",
  "tailnet": "replace-with-stable-tailnet-id",
  "controller_generation": "c1",
  "controller_instance": "i-00000000000000001",
  "image": "ami-00000000000000002",
  "monthly_cap_usd": 750,
  "worker_exchange_monthly_usd": 25,
  "pool": [
    {"Slot":"pilot02", "Generation":"g1", "IP":"10.90.40.133"}
  ]
}
```

The worker defaults to at most five total seats and $750 per month. For larger shared deployments, pass the approved ceilings as `--max-seats N --max-monthly-usd USD` in the root-owned service command. Both the operator ceilings and the provisioner policy must allow the full inventory, including fixed assignments. An enrollment request cannot change either. A pool entry reserves a unique address and a portion of the estimated budget. It creates no AWS resources until the developer requests a machine.

The filesystem worker supports up to 59 distinct addresses in its /26. Leave room for recovery and replacement. Confirm regional vCPU and storage quotas, subnet availability, same-zone capacity and competing allocations before increasing the pool. At 20 standard seats allow 160 vCPUs and 10,000 GiB of gp3 plus shared resources. A quota check cannot guarantee a particular instance type is available during a wake. The controller keeps the exact wake list in pool order, even when an earlier applicant reconnects later. At 59 seats the list uses 3,775 bytes of the [4,096-byte CloudFormation parameter limit](https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/cloudformation-limits.html). Larger installations need separate capacity and routing.

For the default example the worker checks the entire inventory. It uses the [cost calculator](../tools/costs.py) with 744 compute hours, the most expensive configured size, 500 MiB/s root throughput and $2 for additional shared hours, rounded up. Two standard seats reserve $715 under these assumptions. The worker also requires a positive whole-dollar estimate for its host, disk, file exchange and incremental operations. Replace the illustrative $25 with the reviewed monthly estimate rounded up. In this example the total is $740, leaving $10 of headroom. Any estimate above $35 blocks this allocation. An additional seat exceeds $750. Refresh rates and actual shared costs before rollout. This is a planning estimate. Network traffic, retained resources, taxes and other variable costs can exceed it. Keep separate AWS billing alerts active.

## Install the service units

These [systemd assets](../packaging/enrollment/) are opt-in. Installing them does not start the worker. Keep the root-owned approval marker absent during staging. Validate the files on Linux with `bash packaging/enrollment/verify.sh`. This command checks syntax in a disposable root using `systemd-analyze`.

1. Reserve consistent numeric IDs for the `misoexchange` group on both hosts and for the existing `misocontrol` controller user and dedicated `misoprovision` worker user on the storage backend. Create `misoprovision` with a matching private group, no password, no interactive shell and no home. The units assign the supplementary exchange group. Run the services on separate hosts.
2. Mount the two directories in the table above as separate authenticated mounts on both hosts. Configure persistent mount units or fstab entries for your reviewed storage. Use `nosuid,nodev,noexec` and the writer and reader permissions specified above. Use separate exports or equivalent server-enforced per-client permissions. Verify mount sources and read-only flags with `findmnt --mountpoint /var/lib/miso-enrollment/requests` and the corresponding command for `ready`. Both units require real mount points. Validate permissions, file visibility, locking and atomic publication with synthetic files before using employee records.
3. On the worker, prepare a root-owned Python 3.11+ virtual environment at `/opt/miso-provisioner/venv` with reviewed versions of PyYAML, cryptography and boto3. Keep the entire installation read-only to the worker user. Assign a dedicated EC2 instance profile, enforce IMDSv2 and admit no other workloads on that machine. The unit ignores shared AWS profiles and ambient credentials. The controller receives no access to this role or host.

Run from the reviewed deployment checkout on the **worker** as the operator. Use the same mapped account, region, deployment names and domain as the controller.

```bash
install -d -m 0755 /opt/miso-provisioner/{tools,infra/aws} /etc/miso-provisioner
install -d -o misoprovision -g misoprovision -m 0700 /var/lib/miso-provisioner
install -m 0644 tools/{costs,enroll,pilot,selfservice}.py /opt/miso-provisioner/tools/
install -m 0644 infra/aws/{controller.yaml,workstation.yaml,immutable.json} /opt/miso-provisioner/infra/aws/
install -m 0644 packaging/enrollment/miso-provisioner.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemd-analyze verify miso-provisioner.service miso-provisioner.timer
```

Install the three policy files described above, readable only by the worker. Check the worker role and storage isolation on disposable infrastructure first. The service cannot load keys from a developer's AWS profile.

On the **controller**, install the [drop-in](../packaging/enrollment/miso-controller.service.d/30-enrollment.conf) only during a reviewed maintenance window together with the enrollment-enabled configuration and controller build. The drop-in gives the service write access to requests and read-only access to receipts. A missing mount prevents the service from starting.

```bash
install -d -m 0755 /etc/systemd/system/miso-controller.service.d
install -m 0644 packaging/enrollment/miso-controller.service.d/30-enrollment.conf /etc/systemd/system/miso-controller.service.d/
systemctl daemon-reload
systemd-analyze verify miso-controller.service
```

Apply the controller change during the approved restart. Verify the original assignment and SSH path before accepting new reservations. The following **worker-only activation** can create paid resources for pending authorized requests. Confirm the pool, cost estimate, AWS role, active authorizations and reviewed maintenance plan first.

```bash
install -o root -g root -m 0644 /dev/null /etc/miso-provisioner/enabled
systemctl enable --now miso-provisioner.timer
systemctl list-timers miso-provisioner.timer
journalctl -u miso-provisioner.service -n 20
```

The timer starts a single pass five seconds after activation and ten seconds after each previous invocation exits. The worker also takes an exclusive lock. Alert operators on nonzero exit. Each invocation reconciles a pending launch first and exits without calling AWS when there is no work. It checks the request and a heartbeat no older than 90 seconds before writing a bootstrap secret and again before launching the guest. The controller refreshes that heartbeat only on authenticated enrollment polls.

To pause, disable the timer with `systemctl disable --now miso-provisioner.timer`. Allow the current service to finish, check for pending recovery work, then remove the activation marker. A timer stop alone does not cancel an in-flight CloudFormation operation.

For a new assignment the worker checks fleet occupancy and existing grants, generates the guest identity, launches the approved image, checks first boot, closes the bootstrap grant and verifies SSH admission. It then verifies guest protection, the exact new wake list and controller permissions before publishing `ready/<slot>.json`. This contains only the seat, SSH host public key and guest TLS certificate. The controller verifies the reservation and EC2 identity independently. The only failure detail shared with the controller is a Unix timestamp in `<slot>.error`.

## Interrupted launches and recovery

* Restart the same worker against the same protected state. An expired heartbeat prevents a new launch. An already issued launch still needs bootstrap-grant cleanup and verification.
* The private `pending` directory records the approved inputs, secret ARN and stack ID. If the stack response was lost, the worker requires the exact secret ARN, stack identity, approved image and assignment before proceeding. An interrupted wake-list change must match the old or intended allowlist.
* If the secret exists without a confirmed stack, the stack failed, permissions drifted or the inventory changed, stop new launches and reconcile the exact resources through the reviewed operator procedure. Check the enrollment grant, secret retention, controller grants and running costs. The worker never replaces an unexpected instance. Keep the journal intact until the incident is resolved.
* Disable the worker before manual inventory changes. Removing a receipt alone is not offboarding. Revoke access on the controller, verify tunnel closure and retire the exact wake permissions before archiving the corresponding records. Never reuse a slot, generation or disk for another owner.

## Offline checks

Run `python3 -m unittest discover -s tools`. These checks use generated keys and simulated AWS responses. Before admitting another employee, exercise the reviewed deployment in isolation, including live grant closure, exact IAM policy comparison, two-user isolation, revocation and warm return after idle sleep.
