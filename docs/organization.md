# Set up Miso for your organization

The operator deploys the service once. Developers install a Mac CLI, connect to the company tailnet and request a workstation. Each developer owns one private Linux VM. The controller authenticates devices and relays SSH. A separate worker provisions VMs. Only the controller joins Tailscale in AWS. The [controller installer](../packaging/controller/install.sh) starts the standalone `miso-controller` service. The [image build](../image/build.sh) installs `miso-guest` automatically. Developers install just `miso` on the Mac.

## Plan the deployment

| Decide before provisioning | Reference setup |
| --- | --- |
| AWS account and region | An operator with short-lived AWS credentials in us-east-2. Use the twelve-digit AWS account ID as a string. |
| Address space | Two distinct unused /24 networks within 10.0.0.0/8. The shared deployment uses the **team** network. |
| Eligible users | A company email domain, stable tailnet ID, a group of approved users and their own Macs. |
| Budget | Up to 20 standard workstations. Review the [cost model](costs.md), regional quotas, and the worker's planning limit before launching anything. Set separate AWS billing alerts. |
| Distribution | The public CLI discovers the controller over Tailscale. A managed file or private installer is optional. |

## Configure and deploy once

Install Go 1.27.4 or newer, Git, Python 3.12+ and AWS CLI v2. These first steps only download source and dependencies and create local files. Use a new private workspace and keep the deployment journal on encrypted storage.

```sh
umask 077
mkdir "$HOME/miso-operator"
cd "$HOME/miso-operator"
git clone https://github.com/probelabs/miso.git
cd miso
git rev-parse HEAD
python3 -m venv ../venv
. ../venv/bin/activate
python3 -m pip install boto3 cryptography PyYAML
export PROFILE="$HOME/miso-operator/profile.json"
export BUILD="$HOME/miso-operator/build"
export STATE="$HOME/miso-operator/state"
cp profile.example.json "$PROFILE"
```

Review and record the selected commit. Edit [the copied profile](../profile.example.json) outside Git. Set `account`, `domain`, `pilot_login`, `primary` and `team`. The optional single-seat flow needs an operator email, so the profile requires an address in your domain even for a team deployment. Keep credentials out of it.

1. Follow [AWS setup](aws-setup.md) from **Build locally** using the variables above. Run the configuration tool once. Keep the source checkout unchanged and use the generated build for the remaining deployment steps. The template default uses the primary network. Explicitly supply the team prefix for a shared installation.
2. Follow [Prepare the inventory](team-operations.md#prepare-the-inventory) in the generated build. Review the controller, role and worker plans. Applying them creates billable infrastructure. Follow the registration window instructions to connect the controller to the intended tailnet and close the temporary grants.
3. Limit access to the new controller on TCP 443 and 8443. Grant the same eligible group the application capability `<domain>/miso` on that controller. For `example.org` the capability is `example.org/miso`. Check the effective policy including inherited access. Start with one pilot user. See [identity checks](enrollment.md#how-access-works).
4. Verify the worker is polling, the controller is reachable and the deployment's temporary IAM access has closed. Keep the state directory and reviewed commit available for [recovery](team-operations.md#recover-interrupted-bootstrap).

## Choose how developers install Miso

Distribute this tested public CLI revision to everyone on the team. It includes discovery and SSH wake. Keep the executable at the same path when upgrading an enrolled Mac. No private installer repository, AWS credentials on Macs or new inbound ports are required.

```sh
go install github.com/probelabs/miso/cmd/miso@dee0f921d7ea
```

### Configure Tailscale discovery

1. Restrict ownership of [the Tailscale tag](https://tailscale.com/docs/features/tags) `tag:miso-controller` to trusted administrators. Tagging a node changes its identity. Review the existing TCP and application grants before applying the tag to the controller. Leave developer devices untagged.
2. Ensure each eligible Mac sees one tagged controller. On a test Mac connected to the company tailnet, run `miso machine discover`. It reads the controller certificate through the existing TCP 8443 listener and prints JSON without enrolling the Mac, saving trust or creating a VM.
3. Compare `tailnet_id`, `node_id` and `address` with the approved inventory. Compare `sha256` with the operator-side fingerprint below. Share the approved tailnet and fingerprint using a trusted internal channel. Keep the deployment journal private.

Run this on the operator machine using the reviewed `STATE` from setup. It prints the SHA-256 digest of the controller’s public certificate, a 64-character lowercase hexadecimal string.

```sh
python3 - <<'PY'
import hashlib, json, os, pathlib, ssl
pins = pathlib.Path(os.environ["STATE"]) / "config" / "controller-pins.json"
cert = json.loads(pins.read_text())["front"]
print(hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest())
PY
```

For interactive setup, continue to [the first developer session](#first-developer-session). For existing deployments, interactive discovery also supports an untagged controller with the exact MagicDNS name `miso-team`. Users must supply the operator’s full fingerprint.

### Automatic approval for agents

Use this only after authorizing a billable VM. Set `TAILNET_ID` from your independently approved inventory. The stable ID is the `tailnet` value in your reviewed `inventory.json`. Never derive the expected value from the active network at runtime.

```sh
miso machine create --trust=tailnet --tailnet="$TAILNET_ID"
```

Automatic approval requires a matching stable tailnet ID and exactly one controller with `tag:miso-controller`. A hostname cannot authorize unattended enrollment. Existing assignments and managed pins retain their trust settings. On an identity mismatch, stop and review the controller with the operator.

## Prepare the public enrollment file

Skip this section when using discovery. For managed fleets, choose either device management or a configured build below. Use `miso machine create --trust=managed` to require managed configuration. A managed pin takes precedence over discovery even without this flag.

Use the registered controller's **Tailscale IPv4 address**, never its AWS subnet address. Check the address, tailnet, controller identity and certificate fingerprint independently against the reviewed deployment. From the operator shell, set `CONTROLLER_IP` to the verified address without a port. The following creates a new file containing only the address and public server certificate.

```sh
export ENROLLMENT="$HOME/miso-operator/enrollment.json"
python3 - <<'PY'
import ipaddress, json, os, pathlib, ssl
ip = ipaddress.IPv4Address(os.environ["CONTROLLER_IP"])
if ip not in ipaddress.ip_network("100.64.0.0/10"):
    raise ValueError("Expected a Tailscale IPv4 address")
pins = pathlib.Path(os.environ["STATE"]) / "config" / "controller-pins.json"
cert = json.loads(pins.read_text())["front"]
if cert.count("-----BEGIN ") != 1:
    raise ValueError("Expected exactly one public certificate")
ssl.PEM_cert_to_DER_cert(cert)
with open(os.environ["ENROLLMENT"], "x") as out:
    json.dump({"address": f"{ip}:443", "server_ca_pem": cert}, out)
PY
```

Never distribute the state directory, `relay.json`, AWS credentials or private keys. This file establishes which controller the CLI trusts. The controller still checks each user's device and permission.

### Option A — Public CLI with device management

Use your authenticated management system to install the file as `/etc/miso/enrollment.json` on each eligible Mac. Use root ownership for both directory and file with modes 0755 and 0644 respectively. Developers install [the public CLI](#choose-how-developers-install-miso).

### Option B — One company install command

Create an empty private GitHub repository for your installer and clone it. From its root, set `MODULE` to your actual private module path and `REV` to the reviewed public Miso commit. The example assumes the operator shell and directories from above.

```sh
export MODULE=github.com/your-org/workstations
export REV=$(git -C "$HOME/miso-operator/miso" rev-parse HEAD)
go mod init "$MODULE"
mkdir -p cmd/miso
cp "$ENROLLMENT" cmd/miso/enrollment.json
cat > cmd/miso/main.go <<'GO'
package main

import (
    _ "embed"

    "github.com/probelabs/miso/cli"
)

//go:embed enrollment.json
var enrollment string

func main() { cli.Main(enrollment) }
GO
gofmt -w cmd/miso/main.go
go get "github.com/probelabs/miso@$REV"
go mod tidy
go build -o "$HOME/miso-operator/miso-check" ./cmd/miso
"$HOME/miso-operator/miso-check" help --json
```

Review and commit only `go.mod`, `go.sum`, `cmd/miso/main.go` and `cmd/miso/enrollment.json` to the private repository. Grant developers read access and confirm their Git authentication works. Replace both placeholder paths below before sharing.

```sh
GOPRIVATE=github.com/your-org go install github.com/your-org/workstations/cmd/miso@latest
```

## First developer session

Connect to the company tailnet on the Mac and run your team's install command. Put the Go binary directory on PATH. Check `command -v miso` and `miso --help`. First enrollment can create a billable VM.

In an interactive terminal, enroll once and then connect.

```sh
miso machine create
miso ssh
```

Discovery runs automatically when no assignment or managed pin exists. Check the tailnet, your login and controller. Compare the fingerprint with the operator’s trusted copy. Type `yes` for a matching tagged controller. For an untagged `miso-team`, paste the full digest from your operator. Decline if anything differs. With a managed pin, `machine create` requests the billable VM directly. See [SSH and automatic wake](../README.md#ssh-and-automatic-wake) for the optional shortcut and billing controls.

For a normal shell no SSH configuration is needed. For Orca, VS Code, local Herdr or Claude Desktop, follow [editor setup](../README.md#editor-setup) to import the assigned host.

Run `hostname` in the remote shell and `exit` to return. Try [sharing a port](../README.md#share-a-vm-port-with-teammates) using a sample app. Close the preview and idle sessions. Verify hibernation and resume, then check a second user's isolation and [certificate renewal](rotation.md) before wider rollout.

If interrupted during enrollment, repeat `miso machine create` on the same Mac. For a combined interactive setup and shell use `miso open`. Check power with `miso status` from the Mac. Scripts and `miso open --wait` cannot create an assignment implicitly. For discovery, access or assignment errors, see [troubleshooting](enrollment.md#developer-experience).
