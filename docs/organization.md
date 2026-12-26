# Set up Miso for your organization

**Already have a controller?** Send developers straight to [install and connect](../README.md#install-on-macos). They need company Tailscale access and a controller fingerprint. You handle AWS, the Linux image and the controller once.

This walkthrough is for an operator creating a **new shared deployment**. You will finish with one developer connecting from a Mac, hibernating their workstation and reconnecting to the same machine. Start with a single eligible user.

| Stage | Where you work | Done when |
| --- | --- | --- |
| [1. Prepare](#prepare-the-operator-workspace) | Operator workstation | You have a private build for your account and network. No AWS resources yet. |
| [2. Build the infrastructure](aws-setup.md) | AWS CloudFormation and operator shell | The image passes a cold boot and a resume. The private network and egress guard are ready. |
| [3. Launch the services](team-operations.md) | Operator shell and Tailscale admin | The controller is registered, temporary access is closed and the worker is polling. |
| [4. Configure access](#choose-how-developers-install-miso) | Tailscale admin and test Mac | Discovery returns the expected controller and certificate. |
| [5. Verify and roll out](#first-developer-session) | Test Mac and VM | SSH, sleep, resume and isolation checks pass. |

## Plan the deployment

The [reference architecture](../README.md#how-it-works) uses one AWS account and one availability zone in `us-east-2`. There is one Tailscale node in AWS, the controller. A separate worker creates VMs on demand. The [guest service](../internal/guest) comes with the image.

- **Capacity.** Up to 20 standard Linux workstations, each with 8 vCPUs, 32 GiB RAM and 300 GiB of encrypted storage across two volumes. Check EC2 quotas for 160 guest vCPUs plus infrastructure and build hosts. Review the [cost model](costs.md) and set independent billing alerts.
- **Access.** Arrange short-lived AWS operator credentials for CloudFormation, IAM, EC2, networking, S3, Secrets Manager, SSM and deployment checks. Have an operator available to close temporary grants if a session fails. You need Tailscale policy and registration access, a verified stable tailnet ID and an eligible user with an untagged Mac.
- **Network.** Choose two distinct unused `/24` networks inside `10.0.0.0/8`. Check for overlaps with other routes. Shared workstations use `team`. Review the [allowed outbound destinations](../infra/aws/guard/services.txt) for the repositories, package registries and tools you need.

<a name="configure-and-deploy-once"></a>

## Prepare the operator workspace

Install Git, Go 1.27.4+, Python 3.12+ and AWS CLI v2. Use a new directory on private encrypted storage. Keep this shell open through deployment. The commands below only download source and dependencies and create local files.

```sh
umask 077
export ROOT="$HOME/miso-operator"
export PROFILE="$ROOT/profile.json" BUILD="$ROOT/build"
export STATE="$ROOT/state" STAGING="$ROOT/staging"
mkdir "$ROOT" &&
  git clone https://github.com/probelabs/miso.git "$ROOT/miso" &&
  cd "$ROOT/miso" &&
  git rev-parse HEAD &&
  python3 -m venv "$ROOT/venv" &&
  . "$ROOT/venv/bin/activate" &&
  python3 -m pip install boto3 cryptography PyYAML &&
  cp profile.example.json "$PROFILE"
```

Review and record the commit. Edit `$PROFILE` outside the checkout. Replace the example values in [profile.example.json](../profile.example.json). Keep `account` as a 12-digit string. Use a lowercase `domain` and an address in that domain for `pilot_login`. The profile requires this address even when you only deploy the shared service. Keep credentials out of this file.

```sh
python3 tools/configure.py "$PROFILE" "$BUILD" &&
  cd "$BUILD" &&
  python3 tools/deploy_team.py --help
```

The configuration tool exports the committed Git tree and substitutes your profile. It rejects an existing build directory. Keep the original checkout, profile and generated files private. Run all remaining operator commands from **`$BUILD`**. In a new shell restore the variables, activate the same virtual environment and return to that directory.

**Next, [prepare AWS and qualify the image](aws-setup.md).** That guide leads into [controller and worker deployment](team-operations.md). Read the registration steps below before starting the controller’s timed registration window.

<a name="prepare-the-public-enrollment-file"></a>
<a name="option-a--public-cli-with-device-management"></a>
<a name="option-b--one-company-install-command"></a>

## Choose how developers install Miso

Use the [public CLI](../README.md#install-on-macos) with interactive discovery for most teams. The pinned client supports automatic discovery and SSH wake. A private installer is optional. For preconfigured fleets, [distribute a managed pin](managed-install.md). For automation, see [unattended enrollment](#automatic-approval-for-agents).

### Configure Tailscale discovery

1. Restrict ownership of [`tag:miso-controller`](https://tailscale.com/docs/features/tags) to trusted administrators. Apply it only to the registered controller. Tagging changes the node identity. Leave developer devices untagged.
2. Scope [grants](https://tailscale.com/docs/reference/syntax/grants) to your eligible group and this controller. Allow TCP 443 for ordinary access and TCP 8443 for enrollment. Grant that same group the application capability `<domain>/miso` on this destination. For example, the application grant field for `example.org` is `"app":{"example.org/miso":[{}]}`. Check inherited grants too.
3. On the operator machine, print the fingerprint of the controller’s public **front certificate**. The `PINS` value used to review the deployment hashes a whole file and will be different.

```sh
python3 - <<'PY'
import hashlib, json, os, pathlib, ssl
pins = pathlib.Path(os.environ["STATE"]) / "config" / "controller-pins.json"
cert = json.loads(pins.read_text())["front"]
print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest())
PY
```

On a test Mac connected to your tailnet, install the CLI and run `miso machine discover`. This prints JSON without saving trust or requesting a VM. Verify `tailnet_id`, `node_id` and `address` against your inventory and `sha256` against the 64-character digest above. There should be exactly one visible tagged controller. With no tagged candidate, interactive discovery can also use an untagged node named exactly `miso-team` and requires the full operator fingerprint.

## First developer session

Give the test user the approved tailnet, controller identity and fingerprint over a trusted internal channel along with the [quickstart](../README.md#install-on-macos). Keep deployment files private. **The first enrollment can create a billable VM.**

1. On the Mac, run `miso machine create` and verify the prompt. Wait for the assignment. If interrupted, retry on the same Mac with the same keys. [Troubleshoot enrollment](enrollment.md#developer-experience).
2. Run `miso ssh`. In Linux, confirm `id -un` prints `dev` and `systemctl is-active miso-guest.service` prints `active`. Record `hostname`, then `exit`.
3. On the Mac, run `miso hibernate` on the idle test machine. Use `miso status` to watch it sleep. Run `miso ssh -- hostname` to wake it. Check the same hostname, assignment and EC2 instance ID. Verify the worker created only one guest and closed its bootstrap grants.
4. Before widening access, check a second eligible user gets a distinct VM. Verify isolation, grant revocation, [credential renewal](rotation.md), budget enforcement and recovery. Keep `$STATE` and the worker’s journal protected for [recovery](team-operations.md#recover-interrupted-bootstrap).

## Automatic approval for agents

Use this only after authorizing a billable VM. Set `TAILNET_ID` from your independently approved inventory. The stable ID is the `tailnet` value in your reviewed `inventory.json`. Never derive the expected value from the active network at runtime.

```sh
miso machine create --trust=tailnet --tailnet="$TAILNET_ID"
```

Automatic approval requires a matching stable tailnet ID and exactly one controller with `tag:miso-controller`. A hostname cannot authorize unattended enrollment. Existing assignments and managed pins retain their trust settings. On an identity mismatch, stop and review the controller with the operator.
