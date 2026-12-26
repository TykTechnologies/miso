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
	"strings"
	"syscall"

	"github.com/probelabs/miso/internal/policy"
	"go.yaml.in/yaml/v3"
)

// Separate from enrollment. Only the hibernation subtree is sent to the
// controller. A missing subtree leaves the stored policy untouched.
type sshPreferences struct {
	AutoWake string `yaml:"auto_wake"`
}
type preferencesFile struct {
	SSH         *sshPreferences     `yaml:"ssh,omitempty"`
	Editor      string              `yaml:"editor,omitempty"`
	Hibernation *policy.Preferences `yaml:"hibernation,omitempty"`
}

func preferencesPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "", errors.New("cannot resolve preferences directory")
	}
	return filepath.Join(home, ".config", "miso", preferencesFileName), nil
}

const maxYAML = 16 << 10

func readPreferences(path string) ([]byte, error) {
	// Editors may create readable files. Only the owner may change them.
	for _, p := range []string{filepath.Dir(path), path} {
		fi, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		if (p == path && !fi.Mode().IsRegular()) || (p != path && !fi.IsDir()) || fi.Mode().Perm()&0022 != 0 || fi.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
			return nil, fmt.Errorf("expected owner-controlled preferences path without symlinks: %s", p)
		}
	}
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxYAML+1))
	if len(raw) > maxYAML {
		return nil, errors.New("config.yaml exceeds 16 KiB")
	}
	return raw, err
}

// A null or empty timeout could turn an interrupted edit into a reset.
// Only an explicit 'hibernation: {}' clears all personal overrides.
func plainPreferences(n *yaml.Node) bool {
	if n.Anchor != "" || n.Style&yaml.TaggedStyle != 0 {
		return false
	}
	switch n.Kind {
	case yaml.ScalarNode:
		return n.ShortTag() == "!!str" && strings.TrimSpace(n.Value) != ""
	case yaml.DocumentNode, yaml.MappingNode, yaml.SequenceNode:
		for _, child := range n.Content {
			if !plainPreferences(child) {
				return false
			}
		}
		return true
	}
	return false
}

func parsePreferences(raw []byte) (preferencesFile, error) {
	var p preferencesFile
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil || len(doc.Content) != 1 || !plainPreferences(&doc) {
		return p, errors.New("invalid config.yaml; use one YAML mapping with nonempty strings and no aliases")
	}
	d := yaml.NewDecoder(bytes.NewReader(raw))
	d.KnownFields(true)
	if err := d.Decode(&p); err != nil {
		return p, fmt.Errorf("invalid config.yaml: %w", err)
	}
	if d.Decode(new(yaml.Node)) != io.EOF || (p.Editor == "" && p.Hibernation == nil && p.SSH == nil) {
		return p, errors.New("expected one config.yaml document containing ssh, editor or hibernation")
	}
	if p.SSH != nil {
		switch p.SSH.AutoWake {
		case "always", "ask", "never":
		default:
			return p, errors.New("ssh.auto_wake must be always, ask or never")
		}
	}
	switch p.Editor {
	case "", "ssh", "orca", "vscode", "herdr":
	default:
		return p, errors.New("editor must be ssh, orca, vscode or herdr")
	}
	if p.Hibernation != nil {
		return p, p.Hibernation.Validate()
	}
	return p, nil
}

func loadPreferences(path string) (preferencesFile, error) {
	raw, err := readPreferences(path)
	if err != nil || raw == nil {
		return preferencesFile{}, err
	}
	return parsePreferences(raw)
}

func localConfig(ctx context.Context, path string, op operation) error {
	raw, err := readPreferences(path)
	if err != nil {
		return err
	}
	if op.mode == "edit" || op.mode == "set" {
		if err := updatePreferences(ctx, path, raw, op); err != nil {
			return err
		}
		fmt.Println("SSH preferences apply on the next connection. Use miso config sync or miso open to apply hibernation settings.")
		return nil
	}
	if raw == nil {
		fmt.Println("No local preferences. SSH auto-wake defaults to always. Existing controller settings are unchanged.")
		return nil
	}
	if _, err := parsePreferences(raw); err != nil {
		return err
	}
	if op.mode == "show" {
		_, err = os.Stdout.Write(raw)
		return err
	}
	fmt.Println("Valid local preferences. The controller checks company limits on sync.")
	return nil
}

// Preserve comments and schedules when updating one preference.
func setPreference(raw []byte, key, value string) ([]byte, error) {
	fields := []string{"hibernation", "idle_timeout"}
	if key == "ssh.auto_wake" {
		fields = []string{"ssh", "auto_wake"}
	}
	if raw == nil {
		raw = []byte("{}\n")
	} else if _, err := parsePreferences(raw); err != nil {
		return nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	n := doc.Content[0]
	if len(n.Content) == 0 {
		n.Style = 0
	}
	for _, field := range fields {
		i := 0
		for i < len(n.Content) && n.Content[i].Value != field {
			i += 2
		}
		if i == len(n.Content) {
			n.Content = append(n.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: field}, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
		}
		n = n.Content[i+1]
	}
	n.Kind, n.Tag, n.Value = yaml.ScalarNode, "!!str", value
	return yaml.Marshal(&doc)
}

func updatePreferences(ctx context.Context, path string, original []byte, op operation) error {
	data := original
	if op.mode == "set" {
		var err error
		data, err = setPreference(original, op.args[0], op.args[1])
		if err != nil {
			return err
		}
	} else if original == nil {
		data = []byte("# Set an idle duration, or use hibernation: {} to restore company defaults.\nhibernation:\n  idle_timeout: 30m\n")
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".config-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(data)
	if e := f.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	if op.mode == "edit" {
		editor := os.Getenv("VISUAL")
		if editor == "" {
			editor = os.Getenv("EDITOR")
		}
		if editor == "" {
			editor = "/usr/bin/vi"
		}
		cmd := exec.CommandContext(ctx, editor, f.Name())
		cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
		if err = cmd.Run(); err != nil {
			return fmt.Errorf("config editor must be a single executable: %w", err)
		}
	}
	next, err := readPreferences(f.Name())
	if err != nil {
		return err
	}
	if op.mode == "edit" && original == nil && bytes.Equal(data, next) {
		return errors.New("no changes, no preferences saved")
	}
	if _, err = parsePreferences(next); err != nil {
		return err
	}
	current, err := readPreferences(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(current, original) {
		return errors.New("config.yaml changed during edit; retry")
	}
	return os.Rename(f.Name(), path)
}

var errPolicyUnsupported = errors.New("controller did not confirm an idle policy; check controller version with the workstation operator")

func (c *Client) openWithPreferences(ctx context.Context, p *policy.Preferences) (Response, error) {
	if p != nil {
		if _, err := c.Do(ctx, "preferences", Request{Preferences: p}); err != nil {
			return Response{}, fmt.Errorf("open stopped before wake during preferences sync: %w", err)
		}
	}
	return c.Open(ctx)
}

func (c *Client) showPolicy(ctx context.Context, w io.Writer, p *policy.Preferences) error {
	action := "status"
	if p != nil {
		action = "preferences"
	}
	r, err := c.Do(ctx, action, Request{Preferences: p})
	if err != nil {
		return err
	}
	if r.Policy == nil {
		return errPolicyUnsupported
	}
	e := r.Policy
	_, err = fmt.Fprintf(w, "Idle timeout     %s (%s)\nGrace period     %s\nCompany default  %s\nAllowed range    %s to %s\nMaximum hold     %s\n",
		e.IdleTimeout, e.Source, e.GracePeriod, e.Limits.DefaultIdleTimeout, e.Limits.MinIdleTimeout, e.Limits.MaxIdleTimeout, e.Limits.MaxHoldDuration)
	return err
}
