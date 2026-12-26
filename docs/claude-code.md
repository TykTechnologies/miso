# Claude Code with a private workstation

Sign in to Claude Code only where the agent runs. Miso itself needs no Claude account. Both options use the same assigned workstation and [Mac client](../README.md#install-on-macos).

| Goal | Agent and Claude login | Working files | What continues when the laptop sleeps |
| --- | --- | --- | --- |
| [Keep working after closing the laptop](#a-run-the-entire-agent-on-linux) | Linux, inside tmux | VM checkout | The agent and its remote tools until they need input |
| [Keep the Mac editor and offload builds](#b-keep-claude-on-the-mac-and-offload-builds) | Mac | Mac checkout and an explicit copy on the VM | Only separately detached or supervised VM jobs |

On the Mac, connect to your company tailnet and run `miso status`. If you have no assignment yet, follow [first login](../README.md#connect-your-mac).

SSH commands can wake your assigned VM and start compute billing. For agents that should only use a running VM, set `miso config set ssh.auto_wake never` and wake explicitly with `miso open --wait`. See [SSH settings](workstation.md#ssh-and-automatic-wake).

## A. Run the entire agent on Linux

**Mac**

```sh
miso ssh
```

**VM** — use an existing project you are authorized to work on. Substitute your Go checkout for `/data/work/project` and adapt the test packages. Give each concurrent writer its own Git worktree and tmux session.

```sh
cd /data/work/project
tmux new-session -A -s project
```

If Ghostty reports an unsuitable terminal, use `TERM=xterm-256color tmux new-session -A -s project`. Inside the session, verify the path, branch and user before any edit. Attaching to an existing session resumes its previous directory.

```sh
uname -s
id -un
pwd
git status --short --branch
export PATH="/opt/miso/claude-code:$PATH"
claude --version
claude auth status
```

Expect Linux, user `dev` and your VM checkout. Only if you need to sign in, run `claude auth login --claudeai --email YOUR_WORK_EMAIL` on Linux with your work email. Open the fresh link on the Mac in your work browser. Confirm the account and return the code to that same terminal. Never put it in a chat, script or shell command. The CLI stores its login on the VM. Use the Mac route if that is unsuitable.

Apply the [model settings](#model-settings) on Linux. Start Claude Code in this session and try this prompt.

> Check the branch first. Run only `go test -count=1 ./...` here. Show the result and leave the files unchanged.

Press **Ctrl+B**, release both keys, then press **D**. Exit the SSH shell. To return, run `miso ssh` on the Mac and `tmux attach -t project` on Linux. A prompt requiring your approval waits for you. Inspect the existing session before restarting a job.

When finished, exit Claude and close each finished tmux shell with `exit`. Check `tmux ls`. Detached shells can keep the VM running. For an individual temporary sign-in use `claude auth logout` on the same host and in the same configuration directory.

## B. Keep Claude on the Mac and offload builds

Start in the project on your Mac. You need an existing clone of the same project on the VM. No VM Claude login is needed. Your Mac editor and Claude file tools stay local. The example explicitly wakes the VM before checking the checkout. Skip `miso open --wait` if the VM is already ready. For a single authorized command, `miso ssh -- PROGRAM` can wake it directly.

```sh
miso open --wait
repo=/data/work/project
git status --short
git rev-parse HEAD
miso ssh -- git -C "$repo" rev-parse HEAD
miso ssh -- git -C "$repo" status --short
```

If both checkouts are clean and the revisions match, apply the [model settings](#model-settings) on the Mac and give the local agent the exact remote command.

> Run only `miso ssh -- go -C /data/work/project test -count=1 ./...`. Report the exit status and failing package. If SSH fails, stop. Do not run the tests locally.

Review the proposed Bash command before approving. This is explicit remote execution. A natural-language request alone cannot force every tool onto another machine.

### Test a local edit without pushing a branch

On the Mac, start from the local project. Replace the two example file names with the files you intend to send. Check the diff for private material. Include new files only after deliberately staging and reviewing them. Untracked files and dependencies outside the selected paths do not transfer.

```sh
git status --short
git diff --no-ext-diff --no-textconv HEAD -- path/to/file.go path/to/file_test.go
```

Use a fresh directory on the remote machine. Its repository must already contain the exact local base commit. Run this block in Bash or zsh. If anything fails, inspect the worktree before continuing.

```sh
repo=/data/work/project
task="/data/work/check-$(date +%s)"
(
  set -eo pipefail
  base=$(git rev-parse HEAD)
  miso ssh -- git -C "$repo" worktree add --detach "$task" "$base"
  git diff --binary --no-ext-diff --no-textconv HEAD -- path/to/file.go path/to/file_test.go |
    miso ssh -- git -C "$task" apply --index -
  miso ssh -- git -C "$task" status --short
  printf 'Remote worktree %s\n' "$task"
)
```

Compare the remote status with the files you selected. Give Claude the printed path in place of the original repository in the remote test command. The example uses a disposable worktree with a staged patch. Before cleanup, compare any edits, preserve anything important and check for untracked files. Git will refuse a normal worktree removal while files are modified. Avoid force removal.

If the original local diff is unchanged, check the staged patch on Linux and confirm there are no additional changes. From the same Mac shell, reverse only that patch on the temporary worktree and ask Git to remove the clean worktree. If the comparison or any command fails, keep the directory for inspection.

```sh
(
  set -eo pipefail
  : "${task:?missing temporary worktree}" "${repo:?missing repository}"
  case "$task" in /data/work/check-[0-9]*) ;; *) exit 1 ;; esac
  miso ssh -- git -C "$task" status --short
  miso ssh -- git -C "$task" diff --cached --stat
  expected=$(git diff --binary --no-ext-diff --no-textconv HEAD -- path/to/file.go path/to/file_test.go | shasum -a 256)
  actual=$(miso ssh -- git -C "$task" diff --cached --binary --no-ext-diff --no-textconv | shasum -a 256)
  test "$actual" = "$expected"
  git diff --binary --no-ext-diff --no-textconv HEAD -- path/to/file.go path/to/file_test.go |
    miso ssh -- git -C "$task" apply --reverse --index -
  miso ssh -- git -C "$repo" worktree remove "$task"
)
```

Keep test output and ignored files you need outside the disposable tree. Git can delete ignored files when removing a worktree.

For long jobs, use a remote tmux session or [the supervised runner](workstation.md#daily-work). A foreground SSH command can end on disconnect. Hibernation pauses computation until the next wake.

## Model settings

Run this in the terminal that will run Claude Code. Use an approved account with Opus 5.5 access. Do not substitute a model if access is denied. The settings here apply to this shell. Check your organization's managed policy separately.

```sh
export ANTHROPIC_MODEL=claude-opus-5-5
export ANTHROPIC_DEFAULT_OPUS_MODEL="$ANTHROPIC_MODEL"
export ANTHROPIC_DEFAULT_SONNET_MODEL="$ANTHROPIC_MODEL"
export ANTHROPIC_DEFAULT_HAIKU_MODEL="$ANTHROPIC_MODEL"
export ANTHROPIC_DEFAULT_FABLE_MODEL="$ANTHROPIC_MODEL"
export CLAUDE_CODE_SUBAGENT_MODEL="$ANTHROPIC_MODEL"
export CLAUDE_CODE_SUBAGENT_MODEL_FORCE=1
export CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK=1
export CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK=1
claude --model "$ANTHROPIC_MODEL" --settings '{"switchModelsOnFlag":false,"fallbackModel":[]}'
```

Check the exact ID in `/status` before starting. Review [Anthropic's model settings](https://code.claude.com/docs/en/model-config) when changing versions.

## Test record · 25 December 2026

The original pilot CLI ran the agent tests below before the Miso client rename. Both first-party clients reported only `claude-opus-5-5`. Tests used synthetic Go code, restricted tools and non-interactive prompts. The project path and Go commands above are examples.

- Mac CLI 2.1.348 invoked the explicit Linux command and reported a deliberate failure. A reviewed uncommitted change transferred through Git to a detached worktree. The SHA-256 values matched, a Mac-only file stayed local and the rerun returned the VM-only random marker.
- VM CLI 2.1.357 used an isolated work login. A detached tmux job passed with no SSH clients connected. A second run edited one file and passed in a separate worktree. A new Ghostty connection reached the original tmux pane. Sign-out and cleanup were verified.
- The VM originally lacked Ghostty terminal information. Both the xterm fallback and the installed Ghostty terminfo entry were tested. This test did not exercise native Desktop SSH, Zellij, a real laptop suspend or a private project with Claude.
