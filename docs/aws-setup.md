# Prepare AWS for a shared Miso deployment

[Organization setup](organization.md) → **AWS and image** → [Controller and worker](team-operations.md) → [First connection](organization.md#first-developer-session)

Start with an [operator workspace](organization.md#prepare-the-operator-workspace) created by `miso org init`. For manual change sets use templates from `$BUILD/infra/aws`. The CLI uses its embedded foundation template. Links here show the source templates for reference. Keep a private record of stack IDs, outputs, image IDs and digests.

## Package the Linux services

Review the staged source and [allowed egress destinations](../infra/aws/guard/services.txt) in your trusted workspace. For custom image tools, add a reviewed `build/image/site/install.sh` there. It runs as root. Only include shell scripts. Install additional `NAME.sh` scripts as `/usr/local/bin/miso-NAME` for trial verification. Keep credentials out of the image.

Use Bash, Go 1.27.4+ and a C compiler for Go race tests. Use the same CLI release that prepared the workspace. Run this before signing in to AWS. The build runs tests from the workspace and may download Go dependencies.

```sh
miso org build
```

If you used a custom directory, add `--dir PATH`. Record the three SHA-256 digests. Under `state/` you now have `miso` for the VM image, `controller.tgz` and `guard.tar.gz`. A second build refuses to overwrite existing state. Preserve the original workspace for recovery.

## Start the deployment environment

This part is for AWS operators. The image pipeline and stack launcher use Python 3.12+, Go 1.27.4+, Bash and AWS CLI v2. Use your reviewed dependency versions. Keep the shell active through [team deployment](team-operations.md). If you used `--dir`, set `ROOT` to that directory.

```sh
umask 077
export ROOT="$HOME/miso-operator"
export BUILD="$ROOT/build" STATE="$ROOT/state" PROFILE="$ROOT/profile.json"
cd "$BUILD" &&
  python3 -m venv "$ROOT/venv" &&
  . "$ROOT/venv/bin/activate" &&
  python3 -m pip install boto3 cryptography PyYAML &&
  python3 tools/deploy_team.py --help
```

Verify you see the launcher help before proceeding. To resume later, restore these variables, return to `$BUILD` and activate `$ROOT/venv/bin/activate` again. Keep the original `$STATE`.

## Check the image payload

```sh
python3 image/pipeline.py --check --binary "$STATE/miso"
```

Save `payload_sha256`. The image uses the same Linux executable as the controller and guard. Keep all deployment files private.

## Create the network and image

**Billable resources start here.** Use a short-lived operator session. Check the account against `$PROFILE` and review each plan or change set before executing it. Use the exact stack names below.

```sh
export AWS_REGION=us-east-2 AWS_DEFAULT_REGION=us-east-2
aws sts get-caller-identity
```

### 1. Create the foundation

Review `miso org plan` and [foundation.yaml](../infra/aws/foundation.yaml). The CLI supplies the shared team network and defaults to `us-east-2a`. It checks the signed-in account and requires a matching plan digest. Replace `REVIEWED_SHA256` below with the value you reviewed. Pass `--dir "$ROOT"` on each command for a custom workspace.

```sh
miso org deploy --approve REVIEWED_SHA256
miso org status
```

This requests creation of `miso-workstations-foundation-miso` with termination protection. NAT and public IPv4 charges begin here. The command cannot update or replace an existing stack. On interruption check status before retrying. Wait for `CREATE_COMPLETE`. Status reads eight named stacks, so expect `ABSENT` for later stages. Check application health separately.

Verify the VPC CIDR, NAT gateway, private build subnet and artifact bucket. You will pass foundation outputs directly to the next stacks.

### 2. Build a private AMI

Use [synthetic.yaml](../infra/aws/synthetic.yaml) twice, once for each disposable stack below. Both take `PrivateSubnetId`, `BuildSecurityGroupId`, `BucketName` and `AvailabilityZone` from the foundation. Keep `InstanceType=m6a.2xlarge` and `RootThroughput=125` for the standard trial.

| Stack | Purpose | ImageId |
| --- | --- | --- |
| `miso-workstations-builder` | `builder` | Reviewed full x86_64 Amazon Linux 2023 base AMI |
| `miso-workstations-trial` | `benchmark` | Private candidate produced by the builder |

Both disposable stacks use one encrypted 500 GiB root. The builder verifies and preloads Docker images. First boot checks their identities before admitting SSH. The trial runs the full container checks.

Create only the builder first. Verify the instance is private and online in SSM. Set `BUILDER` to its `InstanceId` output, `BUCKET` to the foundation `BucketName` and `VERSION` to a new image version of 1–40 letters, digits, dots or hyphens.

```sh
python3 image/pipeline.py --binary "$STATE/miso" --instance "$BUILDER" --bucket "$BUCKET" --version "$VERSION"
```

The pipeline checks the builder, installs the payload, seals the disk and stops the builder. Compare `payload_sha256` with the local result. Record `candidate` as `GUEST_AMI` and wait for the pipeline to confirm it is private and available.

### 3. Verify the candidate

Create the trial stack now. Only use this disposable, unassigned instance. The benchmark stops and starts it.

```sh
python3 tools/verify_trial.py "$GUEST_AMI"
python3 tools/benchmark.py --stack trial --cycles 1 --cold
```

Check for `MISO_TRIAL_VERIFIED` and a successful cold boot (`restored=false`) followed by hibernation and resume (`restored=true`). The benchmark stops the trial at the end. Have an authorized operator set `MisoImageState=tested` on the verified private AMI, keeping `MisoWorkstation=image` and `MisoDiskLayout=root-500-v1`. Remove the two disposable stacks after checking their resources. Retain the approved AMI and its backing snapshot.

### 4. Isolate workstation traffic

Upload the verified `$STATE/guard.tar.gz` to the foundation bucket at `guard/<sha256>.tar.gz`. Check the uploaded bytes against the guard digest. Create `miso-workstations-perimeter-miso` from [perimeter.yaml](../infra/aws/perimeter.yaml).

| Input | Value |
| --- | --- |
| `VpcId`, `AvailabilityZone`, `NetworkPrefix`, `NatId`, `BucketName` | Same-named foundation outputs |
| `ImageId` | Full Amazon Linux base AMI used for the builder |
| `GuardSHA256` | Verified guard archive digest |
| `Bootstrap` | `open` only for installation |
| `DNSMode` | Start with `audit` for validation |

Verify `MISO_GUARD_STARTED` and the expected digest in the guard instance console. Update the stack to `Bootstrap=closed`. Review DNS policy matches and set `DNSMode=enforce` before enrollment. Verify guests have no direct internet route. Save the perimeter `SubnetId` and the **physical resource ID** of `GuardSG`.

### 5. Create the team network

Create `miso-workstations-team-network` from [team-network.yaml](../infra/aws/team-network.yaml). Set `VpcId` from the foundation and `GuardGroup` from the perimeter’s `GuardSG`. Record all three security group outputs and the new `BucketName`. This second bucket is the private exchange for enrollment. Keep the foundation bucket for build artifacts.

**Continue to [prepare the inventory](team-operations.md#prepare-the-inventory)** with the three permanent stacks, approved image IDs and operator workspace intact.

## Protect workstation data

A developer VM retains its encrypted 500 GiB root after termination. Track retained disks in inventory and billing. A retained disk alone provides no independent backup. The disposable builder and trial discard their roots on termination.

For a protected workstation stack, close enrollment, quiesce applications and cleanly shut down the OS. Confirm the attached volume ID and owner independently. From the rendered build, use [data.py](../infra/aws/data.py) with `--stack "$STACK" snapshot --confirm-volume "$VOLUME"`. After completion run it with `--stack "$STACK" check --snapshot-id "$SNAPSHOT"` before removing the source stack.

A `RootSnapshot` includes the OS, machine identity and potentially sensitive user state. Keep it private and encrypted. Recover files for the same owner from an isolated offline copy. Never boot it as a replacement guest, publish it as a base image or pass it to the older data-only restore path. Existing two-volume stacks still produce a `RestoreSnapshot` of the separate data volume.
