package client

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

type operation struct {
	action string
	mode   string
	args   []string
	input  Request
}

func parse(args []string) (operation, error) {
	if len(args) > 0 {
		switch args[0] {
		case "controller":
			if len(args) == 2 && args[1] == "serve" {
				return operation{action: "host", mode: args[0], args: args[1:]}, nil
			}
		case "guard":
			if len(args) == 6 && args[1] == "serve" && args[2] == "--listen" && args[3] != "" && args[4] == "--allow" && args[5] != "" {
				return operation{action: "host", mode: args[0], args: args[1:]}, nil
			}
		case "guest":
			if len(args) == 2 && args[1] == "serve" || len(args) >= 4 && args[1] == "run" && args[2] == "--" && args[3] != "" {
				return operation{action: "host", mode: args[0], args: args[1:]}, nil
			}
		case "org":
			return parseOrg(args)
		case "login", "status":
			if len(args) == 3 && args[0] == "login" && args[1] == "--config" && args[2] != "" {
				return operation{action: "login", mode: args[1], args: args[2:]}, nil
			}
			if len(args) == 1 {
				return operation{action: args[0]}, nil
			}
			if len(args) == 2 && args[0] == "login" && (args[1] == "--install-key" || args[1] == "--renew") {
				return operation{action: "login", mode: args[1]}, nil
			}
		case "config":
			if len(args) == 2 {
				switch args[1] {
				case "validate", "show", "edit", "sync":
					return operation{action: "config", mode: args[1]}, nil
				}
			}
			if len(args) == 3 && args[1] == "show" && args[2] == "--effective" {
				return operation{action: "config", mode: "effective"}, nil
			}
			if len(args) == 4 && args[1] == "set" && (args[2] == "idle-timeout" || args[2] == "hibernation.idle_timeout" || args[2] == "ssh.auto_wake") && args[3] != "" {
				return operation{action: "config", mode: "set", args: args[2:]}, nil
			}
		case "hold":
			if len(args) == 2 {
				d, err := time.ParseDuration(args[1])
				if err == nil && d >= time.Second && d <= 4*time.Hour && d%time.Second == 0 {
					return operation{action: "hold", input: Request{Seconds: int(d / time.Second)}}, nil
				}
			}
		case "hibernate":
			if len(args) == 1 {
				return operation{action: "sleep"}, nil
			}
		case "machine":
			if len(args) == 2 && args[1] == "hibernate" {
				return operation{action: "sleep"}, nil
			}
			if len(args) == 2 && args[1] == "discover" {
				return operation{action: "discover"}, nil
			}
			if len(args) >= 2 && args[1] == "create" {
				op := operation{action: "create"}
				for _, a := range args[2:] {
					switch {
					case a == "--trust=managed" && op.mode == "":
						op.mode = "managed"
					case a == "--trust=tailnet" && op.mode == "":
						op.mode = "tailnet"
					case strings.HasPrefix(a, "--tailnet=") && len(a) > len("--tailnet=") && op.args == nil:
						op.args = []string{strings.TrimPrefix(a, "--tailnet=")}
					default:
						return operation{}, usageError(args)
					}
				}
				if (op.mode == "tailnet") != (len(op.args) > 0) {
					return operation{}, errors.New("automatic trust requires --trust=tailnet --tailnet=STABLE_ID")
				}
				return op, nil
			}
			if len(args) == 4 && args[1] == "resize" && args[2] == "--size" {
				switch args[3] {
				case "standard", "memory", "large":
					return operation{action: args[1], input: Request{Size: args[3]}}, nil
				}
			}
		case "ssh-proxy":
			if len(args) == 2 {
				return operation{action: "ssh-proxy", mode: args[1]}, nil
			}
		case "share":
			if len(args) == 2 || (len(args) == 3 && args[2] == "--http") {
				port, err := strconv.ParseUint(args[1], 10, 16)
				if err == nil && port > 0 && strconv.FormatUint(port, 10) == args[1] {
					return operation{action: "share", mode: args[1], args: args[2:]}, nil
				}
			}
			return operation{}, errors.New("usage: miso share <port> [--http] (1–65535)")
		case "ssh":
			if len(args) == 1 {
				return operation{action: "ssh"}, nil
			}
			if len(args) >= 3 && args[1] == "--" && args[2] != "" {
				return operation{action: "ssh", args: args[2:]}, nil
			}
		case "open":
			if len(args) == 1 {
				return operation{action: "open", mode: "--ssh"}, nil
			}
			if len(args) == 4 && (args[1] == "--herdr" || args[1] == "--herdr-ssh") && args[2] == "--session" {
				if !namePattern.MatchString(args[3]) {
					return operation{}, errors.New("use 1–24 lowercase letters, digits or hyphens for the session, starting with a letter or digit")
				}
				return operation{action: "open", mode: args[1], args: args[2:]}, nil
			}
			if len(args) == 2 {
				switch args[1] {
				case "--herdr", "--herdr-ssh", "--wait", "--ssh", "--for-claude-desktop", "--orca", "--vscode", "--claude":
					return operation{action: "open", mode: args[1]}, nil
				}
			}
		}
	}
	return operation{}, usageError(args)
}

// Keep JSON, Desktop discovery and the SSH stream clean. A previously
// committed hibernation may have returned as an ordinary Linux boot.
// Keep status JSON, SSH streams and enrollment output machine-readable.
// These dates are local hints. Only the normal TLS checks authorize a connection.
func warnExpiry(w io.Writer, c Config, now time.Time) {
	for _, item := range []struct {
		name, cert, action string
		lead               time.Duration
	}{
		{"Device", c.ClientCert, "Run miso login --renew and coordinate activation with your operator.", 10 * 24 * time.Hour},
		{"Controller", c.ServerCA, "Contact your operator for a managed controller update.", 30 * 24 * time.Hour},
	} {
		block, _ := pem.Decode([]byte(item.cert))
		if block == nil || block.Type != "CERTIFICATE" {
			continue
		}
		leaf, err := x509.ParseCertificate(block.Bytes)
		if err != nil || leaf.NotAfter.After(now.Add(item.lead)) {
			continue
		}
		verb := "expires"
		if !leaf.NotAfter.After(now) {
			verb = "expired"
		}
		fmt.Fprintf(w, "Miso: %s certificate %s %s. %s\n", item.name, verb, leaf.NotAfter.UTC().Format("2006-01-02 15:04 UTC"), item.action)
	}
}

func warnRecovery(w io.Writer, r Response) {
	if r.Guest.State != "ready" {
		return
	}
	if r.Guest.Resume == "cold" {
		fmt.Fprintln(w, "Cold boot. Previous in-memory sessions were lost. Check files and job results before retrying work.")
	}
	if !r.Guest.Auto {
		fmt.Fprintln(w, "Automatic hibernation is disabled. Contact the workstation operator to avoid ongoing charges.")
	}
}

func (op operation) needsIDEProfile() bool {
	return op.action == "open" && op.mode != "--wait" && op.mode != "--ssh" && op.mode != "--herdr-ssh"
}

// Only a terminal session may turn an open into first enrollment. Scripts,
// SSH reconnects and modes that print machine-readable output cannot provision.
func (op operation) interactiveOpen(terminal bool) bool {
	return op.action == "open" && op.mode == "--ssh" && terminal
}

func Launch(ctx context.Context, args []string, publicEnrollment string, host func(context.Context, string, []string) error) error {
	if path, machine, ok := helpTopic(args); ok {
		return printHelp(os.Stdout, path, machine)
	}
	op, err := parse(args)
	if err != nil {
		return err
	}
	if op.action == "host" {
		return host(ctx, op.mode, op.args)
	}
	if op.action == "org" {
		return runOrg(ctx, op, os.Stdout)
	}
	if op.action == "discover" {
		return showDiscovery(ctx, os.Stdout)
	}
	interactive := term.IsTerminal(int(os.Stdin.Fd())) &&
		term.IsTerminal(int(os.Stdout.Fd())) && term.IsTerminal(int(os.Stderr.Fd()))
	firstOpen := op.interactiveOpen(interactive)
	enrolledNow := false
	var local preferencesFile
	if op.action == "open" || (op.action == "config" && op.mode != "effective") {
		path, err := preferencesPath()
		if err != nil {
			return err
		}
		if op.action == "config" && op.mode != "sync" {
			return localConfig(ctx, path, op)
		}
		local, err = loadPreferences(path)
		if err != nil {
			return err
		}
		if op.action == "config" && local.Hibernation == nil {
			return errors.New("no hibernation preferences to sync; use miso config edit")
		}
		if len(args) == 1 && local.Editor != "" {
			op.mode = "--" + local.Editor
		}
	}
	if op.mode == "--herdr-ssh" && (!term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stdout.Fd()))) {
		return errors.New("open --herdr-ssh requires an interactive terminal")
	}
	if op.mode == "--config" {
		dir, err := clientDir()
		if err != nil {
			return err
		}
		return importAssignment(ctx, dir, op.args[0])
	}
	c, dir, err := loadConfig()
	if errors.Is(err, os.ErrNotExist) && (op.action == "login" && op.mode == "" || op.action == "create" || op.action == "open") {
		home, e := clientDir()
		if e != nil {
			return e
		}
		if unassigned(home) != nil {
			return err // Existing assignment with a missing key. Never re-enroll.
		}
		if op.action == "login" {
			message, e := prepareRequest(ctx, home)
			if e == nil {
				fmt.Println(message)
			}
			return e
		}
		if op.action == "open" && !firstOpen {
			return errors.New("no assignment. Run miso open in a terminal or enroll explicitly with miso machine create")
		}
		raw, e := requestAssignment(ctx, home, publicEnrollment, op)
		if e != nil {
			return e
		}
		if op.action == "create" {
			return finishAssignment(ctx, home, raw, interactive && op.mode == "")
		}
		// Continue directly into the normal open path, including profile checks.
		enrolledNow = true
		dir = home
		c, err = activateRequest(ctx, dir, raw, verifyRenewal)
	}
	if err != nil {
		return err
	}
	if op.action != "ssh-proxy" && op.mode != "--renew" {
		warnExpiry(os.Stderr, c, time.Now())
	}
	if op.action == "ssh-proxy" && op.mode != c.Alias() {
		return errors.New("stale or unauthorized workstation alias")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if op.action == "share" {
		// The pinned SSH ProxyCommand loads the device key and authenticates
		// to the controller. Sharing never requests a wake or edits a profile.
		return share(ctx, c, dir, exe, op.mode, len(op.args) > 0)
	}
	if op.action == "login" {
		if err = profile(c, dir, exe); err != nil {
			return err
		}
		if op.mode == "" {
			setupAlias(c, dir, false)
		}
	}
	if op.mode == "--install-key" {
		st, err := os.Stdin.Stat()
		if err != nil || st.Mode()&os.ModeCharDevice != 0 {
			return errors.New("use a trusted enrollment pipe, not interactive input")
		}
		if err = c.installKey(ctx, os.Stdin); err != nil {
			return err
		}
	}
	key, err := c.keychainKey(ctx)
	if err != nil {
		return err
	}
	if op.mode == "--renew" {
		defer clear(key)
		message, err := renew(ctx, dir, key, verifyRenewal)
		if err == nil {
			fmt.Println(message)
		}
		return err
	}
	conf, err := c.TLS(key)
	clear(key)
	if err != nil {
		return err
	}
	api := New(c, conf)
	switch op.action {
	case "config":
		return api.showPolicy(ctx, os.Stdout, local.Hibernation)
	case "ssh-proxy":
		if os.Getenv("MISO_SSH_NO_WAKE") == "1" {
			return api.Proxy(ctx, os.Stdin, os.Stdout)
		}
		path, e := preferencesPath()
		if e != nil {
			return e
		}
		p, e := loadPreferences(path)
		if e != nil {
			return e
		}
		mode := "always"
		if p.SSH != nil {
			mode = p.SSH.AutoWake
		}
		return api.proxyWithWake(ctx, dir, os.Stdin, os.Stdout, mode, confirmSSHStart)
	case "open", "ssh":
		if err = profile(c, dir, exe); err != nil {
			return err
		}
		if enrolledNow {
			setupAlias(c, dir, true)
		}
		if op.action == "open" {
			if op.needsIDEProfile() {
				if err := checkIDEProfile(c, dir); err != nil {
					return err
				}
			}
			r, err := api.openWithPreferences(ctx, local.Hibernation)
			if err != nil {
				return err
			}
			warnRecovery(os.Stderr, r)
			switch op.mode {
			case "--wait":
				return json.NewEncoder(os.Stdout).Encode(r)
			case "--for-claude-desktop":
				fmt.Println(c.Alias())
				return nil
			case "--herdr-ssh", "--herdr":
				exe, argv := herdrCommand(c, dir, op)
				return foreground(ctx, exe, argv...)
			case "--ssh":
			default:
				return gui(ctx, c, op.mode)
			}
		}
		return foreground(ctx, "/usr/bin/ssh", sshArgs(c, dir, op.args)...)
	case "login":
		op.action = "status"
	}
	r, err := api.Do(ctx, op.action, op.input)
	if err != nil {
		return err
	}
	warnRecovery(os.Stderr, r)
	return json.NewEncoder(os.Stdout).Encode(r)
}
