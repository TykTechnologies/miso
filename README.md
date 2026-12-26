# Miso

**A private Linux development machine that wakes up when you SSH in.** Miso gives each developer a persistent EC2 workstation over Tailscale. Run builds, Docker containers and coding agents on Linux while keeping your editor on your Mac. When the machine sits idle, it hibernates.

Your terminals, editor and agents all use the same VM. The standard image includes Git, Go, Node.js, Python, Docker and tmux. New workstations have one encrypted 500 GiB disk shared by Linux, hibernation, Docker and your projects. You bring your own repository and sign in to the tools you use.

| I want to… | Start here |
| --- | --- |
| Join a team that already runs Miso | [Install and connect](#install-on-macos) |
| Host Miso in my own AWS account | [Set up an organization](docs/organization.md) · [Check AWS spend and plan costs](docs/costs.md) |
| Try the code without an AWS deployment | [Run the local checks](CONTRIBUTING.md#run-locally) |

## Install on macOS

You need Go 1.27.4+, Tailscale connected to your organization, access to its Miso controller and the controller fingerprint from your operator. Developers need no AWS credentials. Installing the CLI alone is free. **Creating or waking a VM starts compute charges in your organization’s account.**

If your team supplies a managed build or pins a specific release, follow its install instructions. Otherwise install the public CLI.

```sh
go install github.com/probelabs/miso/cmd/miso@latest
miso help
```

If your shell cannot find `miso`, run `go env GOBIN` and add that directory to `PATH`. If the output is empty, add `$(go env GOPATH)/bin`.

<a name="manual-enrollment"></a>

## Connect your Mac

Run this once from your Mac. If your team assigns machines manually, follow [manual enrollment](docs/workstation.md#manual-enrollment) instead.

```sh
miso machine create
```

Miso discovers your controller automatically. Check the login, tailnet and controller. Compare the full SHA-256 fingerprint with the copy from your operator. Type `yes` for a matching tagged controller. For an untagged `miso-team`, paste the operator’s fingerprint. Stop on any mismatch. A managed client with a pin can request a VM immediately.

Once the assignment is ready, connect from your Mac.

```sh
miso ssh
```

You should land in a Linux shell as `dev`. Check with `uname -s` and `id -un`. Use `exit` to return to your Mac. Next time, just run `miso ssh`. If provisioning is interrupted, repeat `miso machine create` on the same Mac. [Troubleshoot enrollment](docs/enrollment.md#developer-experience).

## Daily work

Clone your project into `/data/work` on Linux. Miso keeps files on the VM between sessions. It does **no automatic file sync** with your Mac. For a long test, run `miso guest run -- go test ./...` in the remote Go checkout and save the log path. A regular foreground command can end if SSH disconnects.

| From your Mac | What happens |
| --- | --- |
| `miso status` | Check readiness and power without waking the machine. |
| `miso ssh` | Resume your assigned VM if needed and open a shell. |
| `miso ssh -- git -C /data/work/project status` | Run one remote command and return its exit status. Substitute your project directory. |
| `miso hold 2h` | Extend awake time for a break. |
| `miso hibernate` | Request sleep. The guest checks for activity first. |

The default policy waits [30 idle minutes and five minutes of grace](docs/workstation.md#when-will-the-vm-sleep). Close unused sessions and containers. Hibernation pauses running work and saves compute charges. Storage and shared infrastructure still cost money. Save work to disk in case the VM cold boots.

<a name="ssh-and-automatic-wake"></a>
<a name="editor-setup"></a>
<a name="private-previews"></a>
<a name="share-a-vm-port-with-teammates"></a>
<a name="discover-commands"></a>

### Workstation guides

- **SSH and automatic wake** — `miso ssh` needs no SSH configuration. The optional `ssh miso` shortcut requires setup. Background reconnects can wake your VM. [Choose a wake policy](docs/workstation.md#ssh-and-automatic-wake).
- **Editor setup** — [Connect VS Code, Orca or Herdr](docs/workstation.md#editor-setup) or [run Claude Code on either machine](docs/claude-code.md).
- **Share a VM port with teammates** — [Preview an HTTP app through your Mac](docs/workstation.md#share-a-vm-port-with-teammates) over Tailscale.
- **Discover commands** — Try `miso help machine resize` or [use JSON help with an agent](docs/workstation.md#discover-commands).

## How it works

```text
Mac ── Tailscale ──► controller ── SSH relay ──► your private Linux VM
                         │                              ▲
                   enrollment request                   │
                         ▼                              │
                    S3 exchange ──► worker ── creates on first use
```

The [controller](internal/controller) checks your Tailscale identity, device certificate and assignment. Only the controller joins the tailnet on the AWS side. The [worker](tools/team_worker.py) verifies capacity and cost limits before provisioning. Reconnecting uses the same assignment.

The [image](image/build.sh) includes development tools, Docker and the [guest service](internal/guest) that checks activity before sleep. The VM has no public address. Its outbound access depends on the organization’s egress policy.

## Self-hosting

The reference deployment runs in one availability zone in AWS `us-east-2`. It supports up to 20 standard workstations. [Start with the organization guide](docs/organization.md). The same CLI prepares a private workspace, packages a Linux executable and previews the AWS network. You can do all three without a Git checkout or AWS credentials.

Linux hosts run the same build under different systemd units. The controller runs `miso controller serve`, each VM runs `miso guest serve` and the outbound proxy runs `miso guard serve` with its network policy. Each host keeps its own permissions. The provisioning worker and parts of the AWS installer still use Python.

## Development and licensing

See [contributing](CONTRIBUTING.md) for local tests and [security](SECURITY.md) for reporting and operational boundaries.

Miso is licensed under the [Apache License 2.0](LICENSE). See [NOTICE](NOTICE). Third-party programs fetched during image builds retain their own licenses. Review their distribution terms before sharing a built image.
