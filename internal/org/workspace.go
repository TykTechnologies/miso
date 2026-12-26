// Package org stages a private operator workspace from a versioned Go install.
// Init does not execute any of the staged files or contact the cloud provider.
package org

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"strings"

	"golang.org/x/mod/module"
	"golang.org/x/mod/sumdb/dirhash"
)

const modulePath = "github.com/probelabs/miso"

type Profile struct {
	AccountLabel      string `json:"account_label,omitempty"`
	Account           string `json:"account"`
	Domain            string `json:"domain"`
	Operator          string `json:"pilot_login"`
	Primary           string `json:"primary"`
	Team              string `json:"team"`
	Namespace         string `json:"namespace,omitempty"`
	PrimaryHost       string `json:"primary_host,omitempty"`
	PilotHost         string `json:"pilot_host,omitempty"`
	OriginalInstance  string `json:"original_instance,omitempty"`
	IsolatedInstance  string `json:"isolated_instance,omitempty"`
	PrecreateProfiles bool   `json:"precreate_profiles,omitempty"`
	BrontoEU          bool   `json:"bronto_eu,omitempty"`
}

func (p Profile) validate() error {
	if !regexp.MustCompile(`^[0-9]{12}$`).MatchString(p.Account) {
		return errors.New("expected a 12-digit AWS account ID")
	}
	user, domain, ok := strings.Cut(p.Operator, "@")
	if !ok || domain != p.Domain || !regexp.MustCompile(`^[a-z0-9._+-]+$`).MatchString(user) ||
		len(domain) > 253 || !strings.Contains(domain, ".") {
		return errors.New("expected a lowercase operator email in the organization domain")
	}
	label := regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	for part := range strings.SplitSeq(domain, ".") {
		if !label.MatchString(part) {
			return errors.New("invalid organization domain")
		}
	}
	for _, network := range []string{p.Primary, p.Team} {
		prefix, err := netip.ParsePrefix(network)
		if err != nil || prefix.Bits() != 24 || prefix != prefix.Masked() || !netip.MustParsePrefix("10.0.0.0/8").Contains(prefix.Addr()) || p.Primary == p.Team {
			return errors.New("expected distinct primary and team /24 networks within 10.0.0.0/8")
		}
	}
	return p.validateSite()
}

// Reuse the Go module cache and pin the result to the checksum recorded by
// go install. A development build must never silently select a different release.
func Init(ctx context.Context, root string, p Profile) error {
	if err := p.validate(); err != nil {
		return err
	}
	info, ok := debug.ReadBuildInfo()
	if !ok || info.Main.Path != modulePath || info.Main.Sum == "" || info.Main.Replace != nil {
		return errors.New("org init requires the versioned public CLI. Run go install github.com/probelabs/miso/cmd/miso@latest")
	}
	if err := os.Mkdir(root, 0700); err != nil {
		return fmt.Errorf("choose a new operator directory: %w", err)
	}
	finished := false
	defer func() {
		if !finished {
			os.RemoveAll(root)
		}
	}()
	ref := modulePath + "@" + info.Main.Version
	// An older Go launcher may have switched toolchains during go install.
	// Reading the existing cache must also work offline with that launcher.
	runGo := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "go", args...)
		cmd.Dir = root
		cmd.Env = append(os.Environ(), "GOWORK=off", "GOFLAGS=")
		raw, err := cmd.Output()
		if err != nil {
			return "", fmt.Errorf("cannot access %s in the Go module cache. Check Go and GOPROXY: %v", ref, err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	cache, err := runGo("env", "GOMODCACHE")
	if err != nil {
		return err
	}
	version, err := module.EscapeVersion(info.Main.Version)
	if err != nil || !filepath.IsAbs(cache) {
		return errors.New("invalid Go module version or cache path")
	}
	src := filepath.Join(cache, modulePath+"@"+version)
	if _, err := os.Stat(src); errors.Is(err, os.ErrNotExist) {
		if _, err = runGo("mod", "download", ref); err != nil {
			return err
		}
	}
	if err := stage(root, src, ref, info.Main.Sum, p); err != nil {
		return err
	}
	finished = true
	return nil
}

func stage(root, source, ref, sum string, p Profile) error {
	build := filepath.Join(root, "build")
	// The module cache is read-only. Copy regular files into a new workspace
	// and verify the actual copy before applying the profile in one pass.
	err := filepath.WalkDir(source, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(source, name)
		if err != nil {
			return err
		}
		dest := filepath.Join(build, rel)
		if d.IsDir() {
			return os.Mkdir(dest, 0700)
		}
		if !d.Type().IsRegular() {
			return fmt.Errorf("unexpected module entry %s", rel)
		}
		data, err := os.ReadFile(name)
		if err != nil {
			return err
		}
		mode := fs.FileMode(0600)
		if strings.HasSuffix(rel, ".sh") {
			mode = 0700
		}
		return os.WriteFile(dest, data, mode)
	})
	if err != nil {
		return err
	}
	digest, err := dirhash.HashDir(build, ref, dirhash.Hash1)
	if err != nil {
		return err
	}
	if digest != sum {
		return errors.New("module contents differ from the installed Miso checksum")
	}
	subst := strings.NewReplacer(
		"123456789012", p.Account,
		"pilot@example.org", p.Operator,
		"example.org", p.Domain,
		"example[.]org", strings.ReplaceAll(p.Domain, ".", "[.]"),
		"10.90.40", strings.TrimSuffix(p.Primary, ".0/24"),
		"10.90.41", strings.TrimSuffix(p.Team, ".0/24"),
	)
	var renames []string
	for _, folder := range []string{"internal", "image", "infra", "tools", "packaging"} {
		err := filepath.WalkDir(filepath.Join(build, folder), func(name string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if p.prefix() != "miso" && (folder == "image" || folder == "packaging") && resourceName.MatchString(d.Name()) {
				renames = append(renames, name)
			}
			if d.IsDir() {
				return nil
			}
			switch filepath.Ext(name) {
			case ".go", ".sh", ".py", ".yaml", ".service", ".conf", "", ".timer":
			default:
				return nil
			}
			data, err := os.ReadFile(name)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(build, name)
			if err != nil {
				return err
			}
			rendered, err := p.renderSite(filepath.ToSlash(rel), subst.Replace(string(data)))
			if err != nil {
				return err
			}
			if strings.HasPrefix(rendered, "#!") {
				if err := os.Chmod(name, 0700); err != nil {
					return err
				}
			}
			if rendered == string(data) {
				return nil
			}
			return os.WriteFile(name, []byte(rendered), 0600)
		})
		if err != nil {
			return err
		}
	}
	if err := p.renameAssets(build, renames); err != nil {
		return err
	}
	profile, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err = os.WriteFile(filepath.Join(root, "profile.json"), append(profile, '\n'), 0600); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(root, "module.txt"), []byte(ref+" "+sum+"\n"+p.stamp()), 0600)
}

func (p Profile) stamp() string {
	raw, _ := json.Marshal(p)
	return fmt.Sprintf("profile-sha256 %x\n", sha256.Sum256(raw))
}

// CheckWorkspace refuses to mix a new profile with a previously rendered build.
func CheckWorkspace(root string, p Profile) error {
	if err := p.validate(); err != nil {
		return err
	}
	info, err := os.ReadFile(filepath.Join(root, "module.txt"))
	if err != nil || !strings.HasPrefix(string(info), modulePath+"@") || !strings.HasSuffix(string(info), "\n"+p.stamp()) {
		return errors.New("expected an unchanged org init profile. Initialize a new workspace for different settings")
	}
	return nil
}
