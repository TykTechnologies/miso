# Miso

Miso is an open-source project from [ProbeLabs](https://github.com/probelabs). Build and test on a private Linux VM over Tailscale. One developer owns one VM. Editors, terminals and agents share that machine.

**Setting up your organization?** [Start here](docs/organization.md). Configure your AWS account and tailnet, deploy one controller and worker, then give developers one install command. The reference setup supports macOS clients and up to 20 private Linux workstations in us-east-2.

**Joining an existing team?** Install the public CLI below and connect your Mac to the company tailnet. Developers need no AWS credentials or private GitHub access for discovery. You can also [run local checks](CONTRIBUTING.md) without cloud resources.

## Install on macOS

Use the tested revision below for discovery and automatic SSH wake. Connect to your company network in Tailscale. Use [Go 1.27.4 or newer](go.mod) and have your operator’s controller fingerprint ready. Creating your first machine starts billing.

```sh
go install github.com/probelabs/miso/cmd/miso@dee0f921d7ea
miso machine create
miso ssh
```

On a new Mac, [verify the controller](#connect-your-mac) when prompted. Wait for provisioning to finish. From then on, use `miso ssh` to resume and connect. No SSH config changes are required. The Linux guest service comes with the VM image. Only the controller joins Tailscale on the AWS side.

If your shell cannot find `miso`, add the directory printed by `go env GOBIN` or, if empty, `$(go env GOPATH)/bin` to PATH. If your team distributes a managed build, use its install command instead.

## Discover commands

Run `miso help` for the command list. Use `miso machine --help` for a group or `miso help machine resize` for a command. Each entry includes prerequisites, syntax, flags, effects, example arguments and output. Help works offline before setup.

For an agent, start with `miso help --json` and inspect `schema_version` and `commands`. Filter using `miso help open --json`. The strings in `usage` and `examples` omit the executable name. Treat examples as documentation. Confirm the user's intent before starting paid resources, changing settings or sharing an application.

```sh
miso status
# If a wake is needed and authorized
miso open --wait
miso ssh -- git -C /data/work/project status
```

`status` and `open --wait` emit JSON. Check `power` and `guest.state`. The SSH command runs on the VM, passes arguments after `--` literally and propagates the exit status. For example, `miso ssh -- git --help` asks remote Git for help. Check the result of any interrupted command before retrying it. A cold boot can lose in-memory work.

## Private previews

### Share a VM port with teammates

Use `miso share` for a temporary preview of an **HTTP app** running on the VM. It forwards traffic through your Mac over SSH. The VM needs no public address or Tailscale installation. This command supports web apps only. For the available flags, run `miso share --help`.

**1. Start the app on the VM.** From your Mac, run `miso ssh`. In the remote shell, start your app on `127.0.0.1:3000`. For a standalone demo with Python 3, serve a temporary directory containing one test page.

```sh
preview=$(mktemp -d) && printf '%s\n' 'Hello from Miso' > "$preview/index.html" &&
  python3 -m http.server 3000 --bind 127.0.0.1 --directory "$preview"
```

**2. Share from a second terminal on the Mac.** Leave the first terminal running. Check the app through SSH, then choose one sharing mode.

```sh
miso ssh -- curl -fsS http://127.0.0.1:3000/
```

| Mac command | Browser connection to your Mac | When to use it |
| --- | --- | --- |
| `miso share 3000` | HTTPS on port 443 | Default on tailnets with HTTPS certificates |
| `miso share 3000 --http` | HTTP on port 8080 | Tailnets without certificates. Tailscale encrypts the network traffic, but the browser sees HTTP. |

Replace `3000` with your VM app's port in both the check and the share command. The Mac's listening port stays the same.

**3. Send the printed MagicDNS URL.** Keep your Mac awake, connected to company Tailscale and running the command. Ask a teammate to open the URL and check for `Hello from Miso`. Other users in your company login domain with Tailscale access to your Mac can also reach it. They can modify data if the app allows it. Keep authentication enabled, use test data and avoid admin consoles. The same Mac hostname is reused across previews.

**4. Stop sharing.** Press Ctrl+C in the Mac terminal. The URL should stop serving the preview. Stop the app separately with Ctrl+C in the VM terminal, then exit the shell. The SSH connections can keep the VM awake.

**Troubleshooting**

- If the check fails or the preview returns 502, verify the app listens on the VM's loopback address and the port matches. For Docker, publish the container port to VM loopback, for example `-p 127.0.0.1:3000:80` for a container serving HTTP on port 80.
- For a 403, check the viewer's company Tailscale account and device identity. If the URL times out, check the Mac's connection, MagicDNS and tailnet access to the selected port.
- Miso requires working Tailscale Serve and connection identity support. If Serve or Funnel is already configured, inspect `tailscale serve status` and coordinate with its owner. Miso leaves existing configuration untouched and never enables Funnel.

## Connect your Mac

Run `miso machine create` once in a terminal. You can also use `miso open` for combined interactive enrollment and connection.

1. Check your Tailscale login, network and controller against your operator’s instructions. Compare the certificate fingerprint with a copy supplied independently by the operator.
2. For a tagged controller, type `yes` only if those details match. For an untagged `miso-team`, paste the full SHA-256 fingerprint from the operator. A managed installation already has the pin. Running `miso machine create` with that pin requests the VM directly.
3. After enrollment, run `miso ssh`. Run `hostname` on the VM and `exit` to return to your Mac. Use `miso status` on the Mac to check power without waking the VM.

If interrupted, repeat the command on the same Mac. Keep your keys and the executable path intact. Miso remembers the controller and stops on unexpected identity changes.

**Optional discovery.** `miso machine discover` inspects the controller without enrolling or saving a pin. Scripts, editor flags and `miso open --wait` need an existing assignment. For unattended provisioning see [managed pins and automatic enrollment](docs/organization.md#choose-how-developers-install-miso).

### Manual enrollment

For deployments with manual assignment, run `miso login` and follow the printed instructions. Share only the public request with the operator. Verify the returned file and assigned alias independently before importing it with `miso login --config "$HOME/Downloads/client.json"`. Keep your private keys and Keychain entries on the Mac.

## Daily work

```sh
miso status
miso ssh
```

Use [Claude Code in tmux or on the Mac with Linux tests](docs/claude-code.md). You sign in to Claude on the machine running it. No agent account is required for Miso. See [identity and enrollment](docs/enrollment.md) for the current checks and the self-service rollout.

### SSH and automatic wake

Use `miso ssh` for a shell or `miso ssh -- id -un` for one command. Both use your assigned machine’s pinned profile. SSH can wake that VM and start compute billing. It cannot provision another VM. Status checks and `miso share` leave a sleeping machine asleep.

| Mac preference | When your VM is asleep |
| --- | --- |
| `miso config set ssh.auto_wake always` (default) | SSH waits for resume. Background editor reconnects can also start billing. |
| `miso config set ssh.auto_wake ask` | Type `yes` in the foreground terminal. Unattended reconnects fail closed. |
| `miso config set ssh.auto_wake never` | Run `miso open --wait` explicitly before SSH. |

**Optional OpenSSH shortcut.** The Go install only installs the binary. During interactive enrollment, Miso offers to create a new SSH config if you have none. If you already have a config, Miso leaves it alone. To enable `ssh miso` on an enrolled Mac, run `miso login` to prepare the shortcut, check that the name is free, and put this line first in `~/.ssh/config`.

```sshconfig
Include ~/.miso/ssh-config
```

Check `ssh -G miso` for your assigned HostKeyAlias, strict host key checking and Miso ProxyCommand. Remove the Include to disable the shortcut. Both SSH routes use the same wake setting. It applies locally on the next connection. After editing an idle schedule, run `miso config sync` separately. SSH does not sync hibernation settings.

### Other commands

| Task | Mac command |
| --- | --- |
| Wake and wait for readiness | `miso open --wait` |
| Check the remote user | `miso ssh -- id -un` |
| Attach directly to a named Herdr session | `miso open --herdr-ssh --session work` |
| Open Orca and select your SSH host | `miso open --orca` |
| Browse the remote workspace in VS Code | `miso open --vscode` |
| Reserve extra time for a break | `miso hold 2h` |
| Request guarded sleep | `miso hibernate` |

## Editor setup

For a terminal, use `miso ssh` directly. The optional `ssh miso` shortcut and the host used by editor launchers are separate.

| How you connect | What to configure on your Mac |
| --- | --- |
| `miso ssh`, `miso ssh -- PROGRAM` or `miso open --herdr-ssh` | Nothing in `~/.ssh/config`. Miso supplies a private profile. |
| `ssh miso` | Opt in to `Include ~/.miso/ssh-config` for the short name. |
| Orca, VS Code Remote SSH, local Herdr or Claude Desktop | Import the assigned host from `~/.miso/*.conf` using the steps below. |

1. Run `miso login` on the enrolled Mac. It prepares the profiles and checks your assignment without waking the VM.
2. Check the `Host` line in your assigned `.conf` file. If that file is already included, keep the existing entry. Otherwise put `Include ~/.miso/*.conf` near the top of `~/.ssh/config`, before matching wildcard rules. Import only trusted Miso files. Avoid importing the same file twice.
3. Run `ssh -G YOUR_ASSIGNED_HOST` with the name from step 2. Verify the user is `dev`, the host key alias matches that assignment, strict checking is enabled and the proxy points to your installed Miso binary. If settings conflict, use `miso ssh` until you resolve them. Keep host key checking enabled.
4. Run the launcher and select that assigned name in the editor. An explicit `miso open` can start the VM even with SSH auto-wake disabled. Later editor reconnects use your SSH wake preference.

If your editor times out during resume, run `miso open --wait` on the Mac and reconnect once it reports ready. All terminals, editors and agents share one VM, its ports and its Docker daemon.

On Linux, keep projects under `/data/work`. In a Go checkout, use `miso-guest run -- go test ./...` for a non-interactive test that can continue after disconnect. Save the job ID and log path, then check the log on return. Close idle sessions and stop unused containers when finished. The reference policy waits 30 idle minutes plus five minutes of grace. Save work regularly because resume can result in a cold boot.

Check the active policy with `miso config show --effective`. The CLI stores the device profile under `~/.miso` and local preferences under `~/.config/miso/config.yaml`.

## How it works

- [CLI](internal/client) handles Mac Keychain enrollment, SSH pinning, editor launches and local preferences.
- [Controller](internal/controller) runs as the separate `miso-controller` service on Linux. It checks tailnet identity, device certificate and assignment before starting the matching EC2 instance or relaying SSH.
- [Provisioning worker](tools/team_worker.py) checks a live reservation, capacity and the cost allowance before it creates an assignment. The controller has no VM creation role.
- [Guest](internal/guest) is installed automatically as `miso-guest` by the [image build](image/build.sh). It coordinates admission, jobs and the final activity check before sleep. A new session and the decision to sleep use the same lock.
- [AWS infrastructure](infra/aws) includes the private network, HTTPS egress guard, IAM policies, storage and monitoring. See [cost estimates](docs/costs.md).
- [Image builder](image) prepares a Linux image without private projects or developer credentials.

## Self-hosting

The reference deployment uses macOS clients, AWS EC2 in us-east-2, Amazon Linux 2023 guests and a private Tailscale controller. The shared configuration supports up to 20 standard workstations. Review costs, IAM, credentials and renewal procedures before creating resources.

1. Copy [the example profile](profile.example.json) outside the repository. Replace the example AWS account, company domain, pilot login and private networks with your inventory.
2. Run `python3 tools/configure.py /path/to/profile.json /path/to/new-private-build` from a clean checkout. This exports the committed tree and applies the profile locally. Keep the output private.
3. Start with the [AWS setup guide](docs/aws-setup.md) to prepare the network and a tested Linux image. Then use the [team deployment guide](docs/team-operations.md) to plan and launch IAM roles, the controller and the worker. [Configure discovery](docs/organization.md#choose-how-developers-install-miso) for your tailnet and run the first enrollment.

To customize a Linux image, add a reviewed `image/site/install.sh` in the generated tree. It runs as root during the build. Only include shell scripts. The builder includes them in the payload digest. Install any additional scripts as `/usr/local/bin/miso-NAME` for `NAME.sh` so the trial can verify their contents. Keep credentials out of the build.

## Development and licensing

See [contributing](CONTRIBUTING.md) for local tests and [security](SECURITY.md) for reporting and operational boundaries.

Miso is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE). Third-party programs fetched during image builds retain their own licenses. Review their distribution terms before sharing a built image.
