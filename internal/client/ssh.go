package client

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
)

var sshPath = regexp.MustCompile(`^/[A-Za-z0-9._/ -]+$`)

func profilePath(c Config, dir string) string { return filepath.Join(dir, c.Alias()+".conf") }

// Do not repoint a stale GUI profile to a different machine. An alias or host
// key conflict requires explicit re-enrollment with a different generation.
func pin(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if errors.Is(err, os.ErrExist) {
		if err = securePath(path, false); err != nil {
			return err
		}
		current, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if !bytes.Equal(current, data) {
			return errors.New("existing pinned SSH profile differs; refusing to replace it")
		}
		return nil
	}
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}

func profile(c Config, dir, exe string) error {
	if !sshPath.MatchString(dir) || !sshPath.MatchString(exe) {
		return errors.New("SSH profile requires safe absolute paths")
	}
	alias := c.Alias()
	known := filepath.Join(dir, alias+".known_hosts")
	if err := pin(known, []byte(alias+" "+c.HostKey+"\n")); err != nil {
		return err
	}
	template := `Host %[1]s
    HostName %[1]s.invalid
    HostKeyAlias %[1]s
    User dev
    Port 22
    IdentityFile "%[2]s/id_ed25519"
    IdentitiesOnly yes
    IdentityAgent none
    HostKeyAlgorithms ssh-ed25519
    BatchMode yes
    StrictHostKeyChecking yes
    UserKnownHostsFile "%[3]s"
    GlobalKnownHostsFile /dev/null
    ForwardAgent no
    ForwardX11 no
    ControlMaster no
    ControlPath none
    UpdateHostKeys no
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    ProxyCommand "%[4]s" ssh-proxy %[1]s
Host *
`
	canonical := fmt.Sprintf(template, alias, dir, known, exe)
	return pin(profilePath(c, dir), []byte(canonical))
}

func shortProfile(c Config, dir string) error {
	raw, err := os.ReadFile(profilePath(c, dir))
	if err != nil {
		return err
	}
	canonical, alias := string(raw), c.Alias()
	// The short name is opt-in via an Include, outside the existing *.conf
	// glob. Preserve the generation-bound host key and proxy arguments.
	short := strings.Replace(canonical, "Host "+alias+"\n", "Host miso\n    ConnectTimeout 600\n", 1)
	return pin(filepath.Join(dir, "ssh-config"), []byte(short))
}

// Only offer to create a new file. Existing SSH configs may contain other
// Includes, Match rules or an unrelated host already named miso.
func offerAlias(dir string, in io.Reader, out io.Writer) {
	const include = "Include ~/" + identityDir + "/ssh-config"
	sshDir := filepath.Join(filepath.Dir(dir), ".ssh")
	path := filepath.Join(sshDir, "config")
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(out, "Optional: for ssh miso, if the name is free, put "+include+" first in ~/.ssh/config.")
		return
	}
	fmt.Fprint(out, "Enable optional ssh miso by creating ~/.ssh/config with "+include+"? Type yes to enable [no]: ")
	if confirmAnswer(in, "yes") != nil {
		return
	}
	if err := os.Mkdir(sshDir, 0700); err != nil && !errors.Is(err, os.ErrExist) || securePath(sshDir, true) != nil || pin(path, []byte(include+"\n")) != nil {
		fmt.Fprintln(out, "Could not enable the shortcut. Use miso ssh.")
	}
}

func setupAlias(c Config, dir string, interactive bool) {
	if err := shortProfile(c, dir); err != nil {
		fmt.Fprintln(os.Stderr, "Optional ssh miso profile unavailable. Use miso ssh.", err)
		return
	}
	if interactive {
		offerAlias(dir, os.Stdin, os.Stderr)
	}
}

// IDEs resolve aliases through the user's OpenSSH configuration. Verify the
// same target, transport and pins as our private -F profile before waking it.
func checkIDEProfile(c Config, dir string) error {
	return compareIDEProfile(c, dir, "")
}

func compareIDEProfile(c Config, dir, config string) error {
	return compareSSHProfile(c, dir, config, c.Alias())
}

func compareSSHProfile(c Config, dir, config, host string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	resolve := func(path, target string) (map[string][]string, error) {
		args := []string{"-G"}
		if path != "" {
			args = append(args, "-F", path)
		}
		cmd := exec.CommandContext(ctx, "/usr/bin/ssh", append(args, target)...)
		cmd.WaitDelay = time.Second
		out, err := cmd.Output()
		if err != nil {
			return nil, errors.New("cannot resolve the workstation alias with ssh -G. Check your OpenSSH configuration")
		}
		// Paths and ProxyCommand can contain quoted spaces. IdentityFile
		// and forwarding directives accumulate across matching Host blocks.
		values := make(map[string][]string)
		for line := range strings.Lines(string(out)) {
			key, value, ok := strings.Cut(strings.TrimSuffix(line, "\n"), " ")
			if ok {
				values[key] = append(values[key], value)
			}
		}
		return values, nil
	}
	want, err := resolve(profilePath(c, dir), c.Alias())
	if err != nil {
		return err
	}
	if len(want["proxycommand"]) != 1 || len(want["identityfile"]) != 1 || len(want["hostkeyalias"]) != 1 {
		return errors.New("incomplete pinned workstation SSH profile")
	}
	got, err := resolve(config, host)
	if err != nil {
		return err
	}
	for _, key := range []string{
		"hostname", "user", "port", "proxycommand", "proxyjump", "proxyusefdpass",
		"hostkeyalias", "hostkeyalgorithms", "stricthostkeychecking", "updatehostkeys",
		"userknownhostsfile", "globalknownhostsfile", "knownhostscommand", "verifyhostkeydns",
		"identityfile", "identitiesonly", "identityagent", "certificatefile", "batchmode",
		"pubkeyauthentication", "passwordauthentication", "kbdinteractiveauthentication",
		"hostbasedauthentication", "gssapiauthentication", "forwardagent", "forwardx11",
		"controlmaster", "controlpath", "controlpersist", "localcommand", "remotecommand",
		"localforward", "remoteforward", "dynamicforward", "tunnel",
	} {
		if !slices.Equal(got[key], want[key]) {
			return fmt.Errorf("SSH option %s differs for %s. Put Include ~/%s/*.conf first in ~/.ssh/config and exclude this alias from conflicting wildcard rules", key, c.Alias(), identityDir)
		}
	}
	return nil
}

func sshArgs(c Config, dir string, argv []string) []string {
	args := []string{"-F", profilePath(c, dir), c.Alias()}
	if len(argv) > 0 {
		quoted := make([]string, len(argv))
		for i, arg := range argv {
			quoted[i] = "'" + strings.ReplaceAll(arg, "'", "'\\''") + "'"
		}
		args = append(args, "exec -- "+strings.Join(quoted, " "))
	}
	return args
}

func herdrCommand(c Config, dir string, op operation) (string, []string) {
	if op.mode == "--herdr-ssh" {
		remote := append([]string{"/usr/bin/env", "HERDR_TELEMETRY=0", "/usr/local/bin/herdr"}, op.args...)
		return "/usr/bin/ssh", append([]string{"-t"}, sshArgs(c, dir, remote)...)
	}
	return "herdr", append([]string{"--remote", c.Alias()}, op.args...)
}

func foreground(ctx context.Context, exe string, argv ...string) error {
	cmd := exec.CommandContext(ctx, exe, argv...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func gui(ctx context.Context, c Config, client string) error {
	switch client {
	case "--vscode":
		return foreground(ctx, "/Applications/Visual Studio Code.app/Contents/Resources/app/bin/code", "--remote", "ssh-remote+"+c.Alias(), "/data/work")
	case "--orca", "--claude":
		app := "Orca"
		if client == "--claude" {
			app = "Claude"
		}
		fmt.Fprintln(os.Stderr, "Choose the SSH target", c.Alias(), "in", app)
		return foreground(ctx, "/usr/bin/open", "-a", app)
	}
	return errors.New("unknown client")
}
