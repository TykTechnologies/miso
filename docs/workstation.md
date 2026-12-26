# Using your Linux workstation

[First connection](../README.md#install-on-macos) · [SSH wake](#ssh-and-automatic-wake) · [Editors](#editor-setup) · [Port sharing](#share-a-vm-port-with-teammates) · [Agents](#discover-commands) · [Troubleshooting](enrollment.md#developer-experience)

These examples use the [public CLI](../README.md#install-on-macos). Run connection commands on your Mac. Run `miso guest run` and your project commands inside the Linux shell.

## Daily work

On your Mac, run `miso status` to check power without waking the VM. Use `miso ssh` to start work. Inside Linux, clone your project under `/data/work` using your approved Git login. Your Mac checkout and its uncommitted edits stay local. [Copy a change with Git](claude-code.md#test-a-local-edit-without-pushing-a-branch) if you want to test it remotely.

On a new workstation, `/data/work` and Docker use the same 500 GiB disk as Linux and hibernation. Check available space with `df -h / /data/work` and Docker usage with `docker system df`. The two filesystem rows show the same space, so count it once. Existing two-volume workstations keep their original layout. Push work you want to keep to your Git remote.

In a Go project on the VM, start a test that can survive a dropped SSH connection.

```sh
miso guest run -- go test ./...
```

On older images, use `miso-guest run -- go test ./...`. This spelling also works on new images. Keep the returned job ID and log path. Reconnect with `miso ssh` and inspect the log before restarting anything. For interactive work use `tmux new -As work` on Linux and detach with Ctrl+B then D. Reattach with the same command. A foreground shell command can end on disconnect.

### When will the VM sleep?

Close idle SSH sessions, exit unused editors and stop unused containers. The reference policy waits 30 idle minutes plus five minutes of grace. Open sessions, running jobs and other activity can delay sleep. A hibernated machine pauses execution. Save changes on disk regularly in case a resume becomes a cold boot.

On the Mac, run `miso config show --effective` to inspect the policy. Use `miso hold 2h` for an extended break or `miso hibernate` to request sleep subject to activity checks. Local preferences live under `~/.config/miso/config.yaml`. Run `miso config sync` after changing the idle schedule. Keep the enrolled device profile in `~/.miso` intact.

### Set your own idle timeout

From your Mac, use these commands to request a 45-minute timeout, validate it locally, apply it and check what the controller accepted.

```sh
miso config set idle-timeout 45m
miso config validate
miso config sync
miso config show --effective
```

To vary the timeout by time of day, use `miso config edit`. For example, put this block in the file in place of the current `hibernation` block. Preserve any other settings. Run the validation, sync and effective policy checks again.

```yaml
hibernation:
  working_hours:
    timezone: Europe/London
    days: [mon, tue, wed, thu, fri]
    start: "09:00"
    end: "18:00"
    idle_timeout: 2h
  outside_working_hours:
    idle_timeout: 20m
```

This changes how long the VM may stay idle. It does not wake the VM at 09:00. The [reference policy](../packaging/controller/hibernation.yaml) accepts 15 minutes through four hours. Your operator can set narrower limits.

## SSH and automatic wake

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

Check `ssh -G miso` for your assigned HostKeyAlias, strict host key checking and Miso ProxyCommand. Remove the Include to disable the shortcut. Both SSH routes use the same wake setting. It applies locally on the next connection. SSH does not sync hibernation settings.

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

## Share a VM port with teammates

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

## Manual enrollment

For deployments with manual assignment, run `miso login` and follow the printed instructions. Share only the public request with the operator. Verify the returned file and assigned alias independently before importing it with `miso login --config "$HOME/Downloads/client.json"`. Keep your private keys and Keychain entries on the Mac.
