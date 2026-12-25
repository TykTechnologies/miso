# Prepare AWS for a shared Miso deployment

An operator prepares the private network and a Linux image once per deployment. The [team launcher](team-operations.md) then creates IAM roles, a Tailscale controller and a provisioning worker. Developers connect through the controller and need no AWS credentials. Only the controller joins the tailnet.

The reference setup uses one Availability Zone in us-east-2. Review [costs](costs.md), quotas, IAM permissions and an independent billing alarm first. NAT, DNS Firewall, storage and running hosts incur charges even with no enrolled users.

## Build locally

Use a Git checkout with Go, Python 3.12+, the [development dependencies](../CONTRIBUTING.md) and AWS CLI v2 for the later live steps. Copy [profile.example.json](../profile.example.json) outside Git and set your AWS account, domain, pilot address and two distinct unused /24 networks. Run the commands below from the checkout with PROFILE set to that private file's absolute path and BUILD set to a new absolute path outside the checkout. These commands need no AWS credentials.

```bash
umask 077
python3 tools/configure.py "$PROFILE" "$BUILD"
cd "$BUILD"
python3 image/pipeline.py --check
python3 infra/aws/guard/package.py "$BUILD/guard.tar.gz"
python3 tools/deploy_team.py --help
```

Record the image payload and guard SHA-256 digests separately. Keep the generated directory private. Review the [allowed egress destinations](../infra/aws/guard/services.txt) before packaging. Changing them requires rebuilding and verifying the guard.

## Create the network and image

Use a short-lived operator session. Confirm the account with `aws sts get-caller-identity` and select us-east-2. The following steps create billable AWS resources. Use the **generated** templates in CloudFormation, inspect each change set before execution and record stack IDs and outputs. The launcher checks the exact stack names below.

1. **Foundation** — Create `miso-workstations-foundation-miso` with [foundation.yaml](../infra/aws/foundation.yaml). Set `Zone` and explicitly set `NetworkPrefix` to the first three octets of **team**, e.g. `10.90.41` for the example. The template default is the primary network. Verify the VPC, NAT, private build subnet and artifact bucket.
2. **Builder** — Use [synthetic.yaml](../infra/aws/synthetic.yaml) in a disposable stack with `Purpose=builder`. Pass the foundation outputs `PrivateSubnetId`, `BuildSecurityGroupId`, `BucketName` and `AvailabilityZone`. Use a reviewed, full x86_64 Amazon Linux 2023 base AMI. Verify the instance is private and managed by SSM. With BUILDER set to its instance ID, BUCKET to the foundation bucket and VERSION to a unique image version, run the [image pipeline](../image/pipeline.py).

   ```bash
   python3 image/pipeline.py --instance "$BUILDER" --bucket "$BUCKET" --version "$VERSION"
   ```

3. **Image qualification** — Record the private candidate AMI ID. Use a separate synthetic stack with `Purpose=benchmark` and `ImageId` set to the candidate. Verify first boot, the development toolchain, hibernation and resume using disposable work. Only after successful validation have an authorized operator mark the image `MisoImageState=tested`. Keep `MisoWorkstation=image`. The launcher checks both tags and private ownership. Remove disposable stacks after verification.
4. **Perimeter** — Upload the verified guard archive to the foundation bucket under `guard/<sha256>.tar.gz`. Verify the uploaded bytes. Create `miso-workstations-perimeter-miso` from [perimeter.yaml](../infra/aws/perimeter.yaml). Pass the foundation outputs `VpcId`, `AvailabilityZone`, `NetworkPrefix`, `NatId` and `BucketName`, the full base AMI as `ImageId`, the guard digest as `GuardSHA256` and `Bootstrap=open`. Verify `MISO_GUARD_STARTED` and the expected digest in the instance console. Close the temporary grant with `Bootstrap=closed`. Review DNS behavior and confirm `DNSMode=enforce` before enrollment. Verify guests have no direct internet route.
5. **Team network** — Create `miso-workstations-team-network` from [team-network.yaml](../infra/aws/team-network.yaml) with the foundation VPC ID and the physical ID of the perimeter's `GuardSG` resource as `GuardGroup`. Record the three security group IDs and the new exchange bucket. The worker uses this exchange bucket separately from the foundation artifact bucket.

Continue with [inventory and deployment](team-operations.md#prepare-the-inventory). Review the generated plan before applying it. Confirm controller registration, closure of temporary grants and a single synthetic enrollment before inviting users. Preserve the operator journal outside Git for recovery.
