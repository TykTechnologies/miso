# Deploy the shared Miso team controller and worker

Use [deploy_team.py](../tools/deploy_team.py) from the repository root for a **new deployment**. It creates the team IAM stack, controller and provisioning worker in that order. It never adopts existing stacks, replaces machines or rotates an existing controller. Keep the original private deployment journal for recovery. A deployment made by another tool needs its own inventory and recovery procedure.

For [developer onboarding](organization.md#first-developer-session), run `miso machine create` once and `miso ssh` on an eligible Mac and confirm that reconnecting uses the same assignment. The controller runs as a separate Linux service. The image includes the guest service and its SSH and sleep hooks. When checking a new image, confirm `systemctl is-active miso-guest.service` inside the VM and check guest readiness with `miso status` on the Mac. The guest needs no Tailscale sign-in. For routine monitoring use `miso status`. An SSH probe can wake a sleeping VM and incur charges. Test automatic wake with an idle test machine, confirm the same assignment and check that no second VM was provisioned.

## Configure a deployment

The checked-in source uses example identities. Prepare a reviewed site profile outside the repository. Use two distinct /24 networks in 10.0.0.0/8 and an approved address in your domain for the optional single-seat flow. The reference values below are placeholders.

```json
{
  "account": "123456789012",
  "domain": "example.org",
  "pilot_login": "pilot@example.org",
  "primary": "10.90.40.0/24",
  "team": "10.90.41.0/24"
}
```

Stage a fresh directory outside the checkout using the [configuration tool](../tools/configure.py). It exports the committed Git tree. Run the rest of these commands from that directory. Keep the generated tree private.

```bash
python3 tools/configure.py PROFILE.json NEW_DIRECTORY
cd NEW_DIRECTORY
python3 tools/deploy_team.py --help
```

The examples use the reference stack names and Ohio region (`us-east-2`). Use the matching names from your staged templates. The team controller uses host .37 and its worker uses .38 on the team network. Slots `miso02` through `miso21` use .134 through .153. Only the controller joins Tailscale. Use the controller’s public identity in the managed CLI. Developers do not receive AWS credentials.

For a fresh deployment, leave both retained instance pins in `tools/selfservice.py` unset. If a managed single-seat guest already occupies capacity, use its independently verified inventory and account for its full cost. The worker checks the instance ID, private address, tags, size and disks of each retained seat and rejects unexpected capacity. An operator must review changes to these pins, the slot layout and the planning limit before deployment. Client requests cannot change them.

### Optional telemetry

CloudWatch metrics are part of the reference deployment. The shared controller ships with Bronto export disabled. To opt in before preparing a new stack, set `BRONTO_EU = True` in the private build’s `tools/team_infra.py`. This enables a timer and adds read access to the single regional SecureString `/miso-workstations/controller/teamc1/otlp-ingest`. Store an ingestion-only key there before activation. Review the EU endpoint, dataset, collection, cost model and fields in the controller installer for your environment. The timer checks the key every 15 minutes. Verify incoming samples after rotation before revoking the old key.

## Prepare the inventory

For a new AWS account, follow [AWS setup](aws-setup.md) first. The launcher uses an existing foundation, perimeter, team network and tested guest image.

1. Before running the launcher, deploy or verify the `miso-workstations-foundation-miso`, `miso-workstations-perimeter-miso` and `miso-workstations-team-network` stacks. The [team network template](../infra/aws/team-network.yaml) takes the approved VPC and guard security group. Verify the private subnets, guard, NAT, DNS, security groups and free addresses against the approved network inventory. Confirm that the exchange bucket is private and restrict modification of published template and artifact keys. The uploader uses conditional writes and compares the complete readback. An authorized bucket writer could still replace an object.
2. Verify the sealed guest image and a full x86_64 Amazon Linux 2023 base image, regional quotas, available capacity and current prices. Twenty standard guests alone require 160 vCPUs. The fixed worker limits are 20 team seats and a $6,600 monthly estimate including any pinned single-seat machines. Supply the reviewed monthly overhead for the extra controller, worker and exchange, rounded up to whole dollars with a minimum of $65. Keep independent cost alerts.
3. Use a pinned checkout and an isolated Python 3.12+ operator environment with reviewed versions of boto3, PyYAML and cryptography. Keep short-lived operator credentials in the approved AWS session. The CLI obtains the account from STS for live commands. Never put credentials, private keys, employee records or deployment state in the checkout.
4. Set `STATE` to a new absolute directory on encrypted private storage outside the repository. Keep the same directory and checkout throughout the rollout. Have a second operator able to close temporary grants if the first operator loses access.

```bash
umask 077
mkdir -m 700 "$STATE"
bash packaging/controller/build.sh "$STATE/controller.tgz"
```

The controller build runs the Go tests. Prepare a reviewed dependency tree under `$STAGING/vendor` for the worker's Amazon Linux 2023 x86_64 **system Python 3.9**, including boto3, botocore, PyYAML, cryptography and their dependencies. Use a locked wheelhouse for that target and verify imports on a disposable matching host. Include only the runtime dependencies. Avoid links, caches, unrelated files and macOS metadata. The worker installer uses the packaged tree directly.

```bash
COPYFILE_DISABLE=1 tar -C "$STAGING" -czf "$STATE/vendor.tgz" vendor
shasum -a 256 "$STATE/controller.tgz" "$STATE/vendor.tgz"
```

Compare both digests to the reviewed build records. Create `$STATE/inventory.json` with these fields. Replace every placeholder with an independently checked value. Use the stable tailnet ID. The three team security group IDs come from `RelaySecurityGroupId`, `SecurityGroupId` and `WorkerSecurityGroupId` respectively. The guest subnet is the perimeter's `SubnetId`.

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

These commands **write to AWS and create billable resources**. Use the authorized deployment role for the named stacks, protected objects and controller bootstrap secret. Allow CloudFormation and IAM readback, EC2 inventory and console checks, and SSM connection status. Keep deployment rights off both hosts. Keep the operator session available through grant closure.

```bash
python3 tools/deploy_team.py roles --state "$STATE" --pins-sha256 "$PINS" --apply-sha256 "$PLAN"
python3 tools/deploy_team.py controller --state "$STATE" --pins-sha256 "$PINS" \
  --apply-sha256 "$PLAN" --diagnostic-seconds 600
```

The first command verifies the uploaded templates and creates `miso-workstations-team-roles`. The second creates `miso-workstations-controller-team` and waits for the matching install marker. The controller's secret and artifact grants close immediately after installation. The optional window keeps operator diagnostics available for at most 900 additional seconds after that step. Omit it to launch the controller with the agent disabled.

During an approved registration window, use a separate authorized operator session to complete Tailscale registration. Verify the node and stable tailnet ID, TLS pin and access policy. Restrict network access to authorized devices on TCP 443 and 8443 and grant the configured enrollment capability only on this controller. Use an approved private maintenance path to run the controller’s Tailscale sign-in, then stop and mask the SSM agent before the window expires. Never send enrollment tokens through Run Command. The tool does not perform registration or masking. Retain evidence of masking separately. The window runs on the operator machine, so loss of that process requires immediate recovery.

## Review and activate the worker

Check the controller's stack ID and instance ID against the protected inventory. Set `CONTROLLER` to that verified EC2 instance ID. Confirm the diagnostics and bootstrap closures before continuing.

```bash
python3 tools/deploy_team.py worker-plan --state "$STATE" --pins-sha256 "$PINS" \
  --controller-instance "$CONTROLLER"
shasum -a 256 "$STATE/worker-plan.json" "$STATE/worker.tgz"
tar -tzf "$STATE/worker.tgz"
```

Review `worker.json`, `worker-plan.json`, `config/provisioner.json`, the bundle contents and the dependency digest. The worker receives public pins, the approved configuration and URLs, the worker code, stack policy, installer and dependencies. Record the two approved digests as `WORKER_PLAN` and `WORKER_SHA`. Keep the exchange clear of unapproved requests. **Installation starts polling immediately**, including during any diagnostic window.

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
