# Deploy the shared Miso team controller and worker

[Organization setup](organization.md) → [AWS and image](aws-setup.md) → **Controller and worker** → [First connection](organization.md#first-developer-session)

Run [deploy_team.py](../tools/deploy_team.py) from `$BUILD` for a **new deployment**. It creates the IAM stack, controller and worker in order. It cannot adopt existing stacks, replace a machine or rotate an existing controller. For an interrupted launch use [the original deployment journal](#recover-interrupted-bootstrap).

<a name="configure-a-deployment"></a>

## Prepare the inventory

The controller installer runs `miso controller serve` under `miso-controller.service` with persistent identity state. The exchange service and the worker remain separate. Keep the worker’s provisioning permissions off the controller. Use `miso org status` for CloudFormation states and the checks below for service readiness.

Start with the operator shell and `$STATE/controller.tgz` from [AWS setup](aws-setup.md). Check the foundation, perimeter and team network stack IDs. Confirm the subnet, guard, DNS rules, egress and available addresses. The controller uses host .37 and its worker .38 on the team network. Slots `miso02` through `miso21` use .134 through .153. Keep the exchange bucket private and restrict all template and artifact writers. The uploader checks the complete readback, but another authorized writer could replace an object later.

For a fresh deployment, omit `original_instance` and `isolated_instance` from the profile. When reproducing an existing fleet, set the relevant fields to independently verified IDs of retained single-seat guests and account for their full cost. The worker checks the instance ID, private address, tags, size and disks of each retained seat and rejects unexpected capacity. An operator must review changes to these pins, the slot layout and the planning limit before deployment. Client requests cannot change them.

### First boot and existing machines

The team worker can have up to three launches in progress. One worker records each reservation in a separate `pending-<slot>` directory and checks outstanding launches before admitting more. If a developer disconnects, let the worker finish closing the bootstrap grant. If a launch stalls, check that slot’s journal and CloudFormation events before retrying. Never start a second worker on a copy of the journal.

By default the guest stack creates its role and instance profile on demand. For a fresh team, setting `"precreate_profiles": true` in the operator profile before `miso org init` moves that work to the roles stack for all 20 slots. Review IAM quotas, the per-slot permissions boundary and both template versions. Each role binds once to its owner and bootstrap secret. If the worker stops after binding, reconcile the role, secret, stack and journal together. Never reassign the role or clear its tags to retry.

Before any upgrade, stop new reservations and let the original worker finish its pending launches. Verify all bootstrap grants have closed. Keep the existing stacks and their matching templates. Provision new machines only with the qualified single-volume AMI, matching IAM policies and worker. Do not apply a new guest template to an existing workstation.

### Optional telemetry

CloudWatch metrics are part of the reference deployment. The shared controller ships with Bronto export disabled. To opt in before preparing a new stack, set `"bronto_eu": true` in the private profile before `miso org init --profile FILE`. This enables a timer and adds read access to the single regional SecureString `/miso-workstations/controller/teamc1/otlp-ingest`. Store an ingestion-only key there before activation. Review the EU endpoint, dataset, collection, cost model and fields in the controller installer for your environment. The installer generates a 500 GiB storage entry for each new team slot. For mixed fleets, set the [actual per-slot sizes](enrollment.md) in the configuration generator before activation so key rotation preserves them. The timer checks the key every 15 minutes. Verify incoming samples after rotation before revoking the old key.

### Package the worker dependencies

Keep the Python 3.12+ operator environment separate. The worker uses **Amazon Linux 2023 x86_64 system Python 3.9**. Supply your own reviewed, locked dependency set and wheelhouse for that target. Include boto3, botocore, PyYAML, cryptography and their dependencies. There is no bundled worker dependency archive.

On a matching disposable build host, set `STAGING` to a fresh directory on that host. Set `WHEELHOUSE` and `LOCKFILE` to the verified wheel directory and hash-pinned requirements file. Run with the target Python interpreter.

```sh
python3 -m pip install --no-index --find-links "$WHEELHOUSE" --only-binary=:all: \
  --require-hashes --no-compile --target "$STAGING/vendor" -r "$LOCKFILE"
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH="$STAGING/vendor" python3 -S -c 'import boto3, botocore, yaml, cryptography'
```

Review the tree for links, caches, unrelated files and platform-specific metadata. On the build host, package the Linux files.

```sh
tar -C "$STAGING" -czf "$STAGING/vendor.tgz" vendor
sha256sum "$STAGING/vendor.tgz"
```

Transfer the archive to `$STATE/vendor.tgz` on the operator machine using your approved artifact channel. Back in the operator shell, compare both digests with the build records.

```sh
shasum -a 256 "$STATE/controller.tgz" "$STATE/vendor.tgz"
```

### Map the stack outputs

Create `$STATE/inventory.json`. Replace every placeholder below with a verified value.

| Fields | Source |
| --- | --- |
| `tailnet` | Stable tailnet ID from your Tailscale inventory |
| `vpc` | Foundation `VpcId` |
| `subnet` | Perimeter `SubnetId` for guests. Avoid `RelaySubnetId`. |
| `bucket` | Team network `BucketName` for the exchange |
| `relay_group`, `guest_group`, `worker_group` | Team network `RelaySecurityGroupId`, `SecurityGroupId`, `WorkerSecurityGroupId` respectively |
| `base_image`, `guest_image` | Full x86_64 AL2023 base AMI and tested workstation AMI respectively |
| `controller_sha256`, `vendor_sha256` | Verified archive digests from the previous step |
| `worker_exchange_monthly_usd` | Reviewed extra controller, worker and exchange costs rounded up to whole dollars, minimum 65. Check [capacity limits](costs.md). |

```json
{
  "tailnet": "<stable-tailnet-id>",
  "vpc": "<vpc-id>",
  "subnet": "<guest-subnet-id>",
  "bucket": "<team-network-BucketName>",
  "relay_group": "<team-relay-group-id>",
  "guest_group": "<team-guest-group-id>",
  "worker_group": "<team-worker-group-id>",
  "base_image": "<approved-amazon-base-ami>",
  "guest_image": "<approved-sealed-guest-ami>",
  "controller_sha256": "<controller-tgz-sha256>",
  "vendor_sha256": "<vendor-tgz-sha256>",
  "worker_exchange_monthly_usd": 65
}
```

## Review the controller and roles offline

`init`, `plan` and `worker-plan` perform local file operations only. Run `init` once. It creates the public pin bundle and a private `config/relay.json` with the two controller keys. Restrict access and keep a protected backup. Never copy the relay file into a worker archive, S3 object or diagnostic output.

```bash
python3 tools/deploy_team.py init --state "$STATE"
shasum -a 256 "$STATE/config/controller-pins.json"
```

Independently verify the two public certificates, record the file digest in the operator inventory and set `PINS` to that reviewed SHA-256. Every plan checks certificate validity, purpose, names and key pairs. A changed pin or previously generated artifact stops the build.

```bash
python3 tools/deploy_team.py plan --state "$STATE" --pins-sha256 "$PINS"
shasum -a 256 "$STATE/plan.json"
```

Inspect `plan.json`, `roles.json`, `controller.json`, `config/config_json`, `config/templates.json` and the content-addressed JSON under `templates/`. Check every create and closure URL, per-slot boundary, execution and submission role, the exact image, network, controller pins and worker permissions. Keep the approved plan digest separately as `PLAN`. Verify that authorized Tailscale peers match the intended rollout and the exchange contains no stale requests.

## Apply the reviewed stacks

Before launching, read [controller registration and grants](organization.md#configure-tailscale-discovery). Have a second operator ready to close temporary access. Arrange a private maintenance session in advance. The example gives you ten minutes after controller installation and three minutes after worker installation. Each window can be set up to 900 seconds.

These commands **write to AWS and create billable resources**. Use the authorized deployment role for the named stacks, protected objects and controller bootstrap secret. Allow CloudFormation and IAM readback, EC2 inventory and console checks, and SSM connection status. Keep deployment rights off both hosts. Keep the operator session available through grant closure. Run the commands individually. Wait for the roles stack to succeed before launching the controller.

```bash
python3 tools/deploy_team.py roles --state "$STATE" --pins-sha256 "$PINS" --apply-sha256 "$PLAN"
python3 tools/deploy_team.py controller --state "$STATE" --pins-sha256 "$PINS" \
  --apply-sha256 "$PLAN" --diagnostic-seconds 600
```

The first command verifies the uploaded templates and creates `miso-workstations-team-roles`. The second creates `miso-workstations-controller-team` and waits for the matching install marker. The controller's secret and artifact grants close immediately after installation. The optional window keeps operator diagnostics available for at most 900 additional seconds after that step. Omit it to launch the controller with the SSM agent disabled.

During an approved registration window, use a separate authorized operator session to complete Tailscale registration. Verify the node and stable tailnet ID, TLS pin and access policy. Restrict network access to authorized devices on TCP 443 and 8443 and grant the configured enrollment capability only on this controller. Use an approved private maintenance path to run the controller’s Tailscale sign-in, then stop and mask the SSM agent before the window expires. Never send enrollment tokens through Run Command. The tool does not perform registration or masking. Retain evidence of masking separately. The window runs on the operator machine, so loss of that process requires immediate recovery.

## Review and activate the worker

Check the controller's stack ID and instance ID against the protected inventory. Set `CONTROLLER` to that verified EC2 instance ID. Confirm the diagnostics and bootstrap closures before continuing.

```bash
python3 tools/deploy_team.py worker-plan --state "$STATE" --pins-sha256 "$PINS" \
  --controller-instance "$CONTROLLER"
shasum -a 256 "$STATE/worker-plan.json" "$STATE/worker.tgz"
tar -tzf "$STATE/worker.tgz"
```

Review `worker.json`, `worker-plan.json`, `config/provisioner.json`, the bundle contents and the dependency digest. The worker receives public pins, the approved configuration and URLs, the worker code, stack policy, installer and dependencies. Set `WORKER_PLAN` to the approved digest of `worker-plan.json` and `WORKER_SHA` to the approved digest of `worker.tgz`. Keep the exchange clear of unapproved requests. **Installation starts polling immediately**, including during any diagnostic window.

```bash
python3 tools/deploy_team.py worker --state "$STATE" --pins-sha256 "$PINS" \
  --controller-instance "$CONTROLLER" --apply-sha256 "$WORKER_PLAN" \
  --worker-sha256 "$WORKER_SHA" --diagnostic-seconds 180
```

The worker template starts the SSM agent during setup. Use the approved window to stop and mask it. The tool checks `MISO_WORKER_ACTIVE`, sets `Install=closed`, checks the worker role and verifies SSM disconnection. With no extra window, the tool closes immediately after the marker. Verify the exchange and worker logs, then test one authorized enrollment before widening access. Confirm closure of the guest's enrollment grant, SSH admission, its recorded identity and effective self-stop permissions. Preserve the worker's private provisioning journal and disk across outages.

## Onboard developers

Once the controller and worker pass verification, [configure discovery or distribute a managed pin](organization.md#choose-how-developers-install-miso). Review the effective Tailscale grants before tagging the controller. Test `miso machine discover` and one authorized enrollment before widening access.

## Recover interrupted bootstrap

The launcher records a random deployment tag, parameters and template digest before each stack submission. It records the exact stack ID on receipt. It attempts closure on errors, Ctrl+C and SIGTERM. A host failure, lost credentials, a failed stack or a second interruption can still leave temporary permissions active. Treat any unconfirmed cleanup as urgent. Check the exact stack, tags, instance and IAM grants and use the same private state. Once a launch process exits, run the corresponding recovery command.

```bash
python3 tools/deploy_team.py close-controller --state "$STATE"
python3 tools/deploy_team.py close-worker --state "$STATE"
```

The close commands only disable temporary settings on journal-matched stacks. They can run without the original archives or unexpired pins. A lost stack ID can be recovered by matching the submission tag and template. If IAM or SSM status is still converging, verify the actual IAM grants and repeat the close command. A successful close does not prove that installation, registration or agent masking succeeded.

If a controller secret request exists without a stack receipt, check the secret metadata, stack history and any remaining grants through the approved operator procedure. If a stack failed, drifted or lacks a matching journal, inspect its exact resources and close temporary permissions under the incident procedure. Do not discard a journal to force a retry. The tool never deletes secrets, disks or stacks. Follow the approved retention policy for bootstrap secrets, build artifacts and private backups.
