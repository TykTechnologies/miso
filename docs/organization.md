# Set up Miso for your organization

**Already have a controller?** Send developers straight to [install and connect](../README.md#install-on-macos). They need company Tailscale access and a controller fingerprint. You handle AWS, the Linux image and the controller once.

As the operator, install the same Go CLI as your developers. Run `miso org init` to prepare a private workspace, `miso org plan` to preview the AWS network and `miso org build` to package the services. These steps work without a Git checkout, a Python environment or AWS credentials.

**What else will I need?** The [AWS deployment](aws-setup.md) uses the Go SDK for network creation and stack status. The image pipeline, controller bootstrap, exchange and provisioning worker still use Python. Developers only need the CLI and Tailscale to connect.

| Stage | Where you work | Done when |
| --- | --- | --- |
| [1. Prepare](#prepare-the-operator-workspace) | Operator workstation | You have a private build for your account and network. No AWS resources yet. |
| [2. Build the infrastructure](aws-setup.md) | AWS CloudFormation and operator shell | The image passes a cold boot and a resume. The private network and egress guard are ready. |
| [3. Launch the services](team-operations.md) | Operator shell and Tailscale admin | The controller is registered, temporary access is closed and the worker is polling. |
| [4. Configure access](#choose-how-developers-install-miso) | Tailscale admin and test Mac | Discovery returns the expected controller and certificate. |
| [5. Verify and roll out](#first-developer-session) | Test Mac and VM | SSH, sleep, resume and isolation checks pass. |

## Plan the deployment

The [reference architecture](../README.md#how-it-works) uses one AWS account and one availability zone in `us-east-2`. There is one Tailscale node in AWS, the controller. A separate worker creates VMs on demand. The [guest service](../internal/guest) comes with the image.

- **Capacity.** Up to 20 standard Linux workstations, each with 8 vCPUs, 32 GiB RAM and one encrypted 500 GiB gp3 root volume. Check EC2 quotas for 160 guest vCPUs and 10,000 GiB of gp3 plus infrastructure and build hosts. Review the [cost model](costs.md) and set independent billing alerts.
- **Access.** Arrange short-lived AWS operator credentials for CloudFormation, IAM, EC2, networking, S3, Secrets Manager, SSM and deployment checks. Have an operator available to close temporary grants if a session fails. You need Tailscale policy and registration access, a verified stable tailnet ID and an eligible user with an untagged Mac.
- **Network.** Choose two distinct unused `/24` networks inside `10.0.0.0/8`. Check for overlaps with other routes. Shared workstations use `team`. Review the [allowed outbound destinations](../infra/aws/guard/services.txt) for the repositories, package registries and tools you need.

<a name="configure-and-deploy-once"></a>

## Prepare the operator workspace

Use Go 1.27.4+ with the Go binary directory on your `PATH`. Install the public CLI and check that it lists `org init`.

```sh
go install github.com/probelabs/miso/cmd/miso@latest
miso org --help
```

Run this on the operator machine after replacing the example values. Use the 12-digit AWS account ID and a lowercase work email. The email domain defines the organization. The operator address fills the single-seat configuration. It does not grant anyone access.

```sh
miso org init \
  --account 123456789012 \
  --operator ops@example.org \
  --primary 10.90.40.0/24 \
  --team 10.90.41.0/24
```

Expect the workspace path and the team network prefix, `10.90.41` in this example. Miso uses Go’s module cache, fetching the exact installed version if necessary. It verifies the checksum before applying your settings. It never overwrites an existing workspace.

| Inside `~/miso-operator` | What to review |
| --- | --- |
| `profile.json` | Your account, operator, domain and network choices |
| `module.txt` | The exact version and checksum used to prepare this build |
| `build/` | Configured deployment tools and templates, ready for the next step |

Keep the workspace outside Git on encrypted storage. To use another path, add `--dir PATH` to each `miso org` command. For an existing [profile](../profile.example.json), use `miso org init --profile /path/to/profile.json` instead of the four flags. Keep the original workspace for recovery.

### Existing fleets

For a new installation, use the five fields in the example profile. Operators reproducing an existing deployment can supply additional fields with `--profile`.

| Optional field | Purpose |
| --- | --- |
| `namespace` | Existing service and AWS resource prefix, 2–12 lowercase letters. Defaults to `miso`. Keeps team slot IDs, the shared hostname and the developer CLI unchanged. |
| `account_label` | AWS account display name in the workstation template description. |
| `primary_host`, `pilot_host` | DNS names for the two single-seat controllers. |
| `original_instance`, `isolated_instance` | Retained EC2 instance IDs to include in the worker’s capacity and cost checks. |
| `precreate_profiles` | Optional for new teams. Prepare guest IAM roles and instance profiles during setup to shorten the launch path. [Review the trade-offs](team-operations.md#first-boot-and-existing-machines) first. Defaults to `false`. |
| `bronto_eu` | Set to `true` only for a reviewed Bronto EU deployment. The ingestion key stays in AWS. |

Keep this profile private. Run `miso org build` to prepare packages and `miso org status` for read-only CloudFormation checks. Profiles with a non-default namespace or retained machines cannot run the new-foundation plan or deploy commands. These settings do not migrate a fleet, change an assignment or grant access.

For upgrades, compare the rendered guest templates with the last approved build. From the configured `build/` directory, run `python3 tools/team_templates.py --check REVIEWED_SHA256`. This checks both enrollment states of every slot offline. Investigate any difference before changing the expected digest.

### Preview the network

```sh
miso org plan
```

Check `account`, `zone` and `team_cidr`. This is an offline preview of the shared network only. Save `approval_sha256` for the [foundation step](aws-setup.md#1-create-the-foundation). To change accounts or networks, prepare another workspace. For a different zone, specify the same `--zone` on plan and deploy.

### What runs where?

| Host | Started by systemd | Responsibility |
| --- | --- | --- |
| Controller | `miso controller serve` | Tailscale identity, enrollment, SSH relay, wake and monitoring |
| Workstation | `miso guest serve` | Activity checks and hibernation of this VM |
| Egress guard | `miso guard serve --listen IP:3128 --allow FILE` | Apply the reviewed outbound policy |
| Provisioning worker | [Python worker](../tools/team_worker.py) | Check capacity and cost before creating an assignment |

The first three hosts use the same Linux executable. Installers supply different configuration and AWS roles. Running the controller command on a laptop cannot register a host or create infrastructure. To inspect the entry point from any platform, use `miso controller serve --help`.

**Next, [package the services and build the AWS image](aws-setup.md).** Then [deploy the controller and worker](team-operations.md). Read the registration steps below before starting the controller’s timed registration window.

<a name="prepare-the-public-enrollment-file"></a>
<a name="option-a--public-cli-with-device-management"></a>
<a name="option-b--one-company-install-command"></a>

## Choose how developers install Miso

Use the [public CLI](../README.md#install-on-macos) with interactive discovery for most teams. A private installer is optional. For preconfigured fleets, [distribute a managed pin](managed-install.md). For automation, see [unattended enrollment](#automatic-approval-for-agents).

### Configure Tailscale discovery

1. Restrict ownership of [`tag:miso-controller`](https://tailscale.com/docs/features/tags) to trusted administrators. Apply it only to the registered controller. Tagging changes the node identity. Leave developer devices untagged.
2. Scope [grants](https://tailscale.com/docs/reference/syntax/grants) to your eligible group and this controller. Allow TCP 443 for ordinary access and TCP 8443 for enrollment. Grant that same group the application capability `<domain>/miso` on this destination. For example, the application grant field for `example.org` is `"app":{"example.org/miso":[{}]}`. Check inherited grants too.
3. On the operator machine, print the fingerprint of the controller’s public **front certificate**. The `PINS` value used to review the deployment hashes a whole file and will be different.

```sh
miso org fingerprint
```

On a test Mac connected to your tailnet, install the CLI and run `miso machine discover`. This prints JSON without saving trust or requesting a VM. Verify `tailnet_id`, `node_id` and `address` against your inventory and `sha256` against the 64-character digest above. There should be exactly one visible tagged controller. With no tagged candidate, interactive discovery can also use an untagged node named exactly `miso-team` and requires the full operator fingerprint.

## Check AWS charges

Run [`miso org spend`](costs.md#check-actual-spend) in your operator environment for the current UTC month. Use `miso org spend --help` for usage estimates and per-seat attribution. Keep billing permissions on the operator account.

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
