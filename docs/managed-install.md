# Distribute a controller pin to managed Macs

For ordinary developer installs use [interactive discovery](organization.md#choose-how-developers-install-miso). For unattended setup, distribute the public CLI and a **configuration file** through device management. Both options work without a private installer. The optional custom builds below are for teams that need a bundled pin.

Use the [operator workspace](organization.md#prepare-the-operator-workspace) with a registered controller and existing `state/config/controller-pins.json`. Existing assignments retain their pins when you update the installer.

## Prepare the public enrollment file

Check the controller’s Tailscale IPv4 address, login domain and certificate against your reviewed deployment. Substitute the controller’s Tailscale IP below. Miso reads the public front certificate locally and fills in port 443. Keep the output private to your organization.

```sh
export ENROLLMENT="$HOME/miso-operator/enrollment.json"
(set -C && miso org enrollment --address 100.64.0.1 > "$ENROLLMENT")
```

Check the command succeeded and the file contains only `address` and `server_ca_pem`. The shell refuses to overwrite an existing file. A managed pin takes precedence over discovery.

Never distribute the state directory, `relay.json`, AWS credentials or private keys. This file establishes which controller the CLI trusts. The controller still checks each user's device and permission.

### Option A — Public CLI with device management

Use your authenticated management system to install the file as `/etc/miso/enrollment.json` on each eligible Mac. Use root ownership for both directory and file with modes 0755 and 0644 respectively. Developers install [the public CLI](../README.md#install-on-macos).

### Option B — One company install command

Create an empty private GitHub repository for your installer and clone it. From its root, set `MODULE` to your actual private module path and `REV` to the reviewed public Miso commit. The example uses the operator workspace’s exact public release.

```sh
export MODULE=github.com/your-org/workstations
export REV=$(cut -d" " -f1 "$HOME/miso-operator/module.txt" | cut -d@ -f2)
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

### Option C — Prebuilt binary

An operator who distributes an authenticated CLI binary can bind it to one controller at build time. Use the same two-field public enrollment JSON as the managed file, verified independently. Never bundle client or server private keys. The supplied value is visible in build metadata. A bound binary always uses its embedded identity for first enrollment and rejects malformed data. Existing local assignments retain their own pins.

From a checkout of the reviewed client revision, build on macOS.

```sh
pin=$(base64 < "$ENROLLMENT" | tr -d '\n')
test -n "$pin" || exit 1
go build -mod=readonly -trimpath -buildvcs=false \
  -ldflags "-X github.com/probelabs/miso/internal/client.enrollmentBootstrap=$pin" \
  -o miso ./cmd/miso
```

Use one source of bundled identity per build. A command with both an embedded document and a linker override rejects first enrollment. Keep the install path stable when upgrading. Distribute the updated version before controller rotation and follow the separate procedure for enrolled devices.

Test your chosen option on a clean eligible Mac using [the first developer session](organization.md#first-developer-session). Use `miso machine create --trust=managed` to fail if the managed configuration is missing.
