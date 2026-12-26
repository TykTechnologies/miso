package org

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// These are operator settings for existing installations. They never come from
// enrollment requests. Slot names, IAM paths for team roles, the application
// capability and developer identities remain stable across host builds.
func (p Profile) prefix() string {
	if p.Namespace != "" {
		return p.Namespace
	}
	return "miso"
}

func (p Profile) existingFleet() bool {
	return p.prefix() != "miso" || p.OriginalInstance != "" || p.IsolatedInstance != ""
}

func (p Profile) validateSite() error {
	if p.AccountLabel != "" && !regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 -]{0,62}$`).MatchString(p.AccountLabel) {
		return errors.New("expected a short AWS account display name")
	}
	if !regexp.MustCompile(`^[a-z]{2,12}$`).MatchString(p.prefix()) {
		return errors.New("namespace requires 2-12 lowercase letters")
	}
	for _, host := range []string{p.PrimaryHost, p.PilotHost} {
		if host != "" && (!regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,61}[a-z0-9]$`).MatchString(host) || host == "miso-team") {
			return errors.New("invalid single-seat hostname")
		}
	}
	primary, pilot := p.PrimaryHost, p.PilotHost
	if primary == "" {
		primary = "miso-controller"
	}
	if pilot == "" {
		pilot = "miso-pilot"
	}
	if primary == pilot {
		return errors.New("duplicate single-seat hostname")
	}
	for _, id := range []string{p.OriginalInstance, p.IsolatedInstance} {
		if id != "" && !regexp.MustCompile(`^i-[0-9a-f]{17}$`).MatchString(id) {
			return errors.New("invalid retained instance ID")
		}
	}
	if p.OriginalInstance != "" && p.OriginalInstance == p.IsolatedInstance {
		return errors.New("duplicate retained instance ID")
	}
	return nil
}

var (
	resourceName = regexp.MustCompile(`\bmiso-(controller|guest|admit|bake|bench|dev-|enroll\b|first-boot|guard|listen|owner|seal|trial-|validation|verify|workstation)`)
	tagName      = regexp.MustCompile(`\bMiso(DiskLayout|Slot|Generation|Workstation|ImageState|Owner|BootstrapSuffix|/Workstations|BaseAMI|BuildSha|SourceVolume|" \+ (?:k|name)| workstation| developer workstation|-Workstations-Pilot)`)
	envName      = regexp.MustCompile(`\bMISO_([A-Z0-9_]+)`)
)

func (p Profile) renderSite(rel, s string) (string, error) {
	prefix := p.prefix()
	tag := strings.ToUpper(prefix[:1]) + prefix[1:]
	var configErr error
	set := func(old, next string) {
		if strings.Count(s, old) != 1 {
			configErr = fmt.Errorf("unexpected site setting in %s: %s", rel, old)
			return
		}
		s = strings.Replace(s, old, next, 1)
	}
	switch rel {
	case "infra/aws/workstation.yaml":
		if p.AccountLabel != "" {
			set("in the designated AWS account.", "in "+p.AccountLabel+".")
		}
	case "tools/team_templates.py":
		if p.PrecreateProfiles {
			set("PRECREATE_PROFILES = False", "PRECREATE_PROFILES = True")
		}
	case "tools/team_infra.py":
		if p.BrontoEU {
			set("BRONTO_EU = False", "BRONTO_EU = True")
		}
	case "tools/selfservice.py":
		for name, id := range map[string]string{"ORIGINAL_INSTANCE": p.OriginalInstance, "ISOLATED_INSTANCE": p.IsolatedInstance} {
			if id != "" {
				set(name+" = None", name+" = "+strconv.Quote(id))
			}
		}
	case "internal/deployment/defaults.go":
		fields := map[string]string{"PrimaryHost": p.PrimaryHost, "PilotHost": p.PilotHost}
		if prefix != "miso" {
			fields["TagPrefix"] = tag
			fields["ControllerName"] = prefix + "-controller"
			fields["GuestName"] = prefix + "-guest"
			fields["JobPrefix"] = prefix + "-job"
			fields["OTLPEnv"] = strings.ToUpper(prefix) + "_OTLP_CONFIG_FILE"
			fields["OTLPService"] = prefix + "-dev-workstations"
			fields["OTLPScope"] = prefix + ".controller"
		}
		for name, value := range fields {
			if value == "" {
				continue
			}
			re := regexp.MustCompile(`(?m)^([ \t]*` + name + `[ \t]*=[ \t]*)"[^"]+"$`)
			if len(re.FindAllStringIndex(s, -1)) != 1 {
				return "", fmt.Errorf("expected one deployment constant for %s", name)
			}
			s = re.ReplaceAllString(s, "$1"+strconv.Quote(value))
		}
		return s, nil
	}
	if configErr != nil {
		return "", configErr
	}
	if prefix == "miso" || strings.HasSuffix(rel, ".go") {
		return s, nil
	}
	s = tagName.ReplaceAllString(s, tag+"$1")
	s = envName.ReplaceAllStringFunc(s, func(k string) string {
		if k == "MISO_WORKER_ACTIVE" || k == "MISO_GUEST_SMOKE" || strings.HasPrefix(k, "MISO_TEST_") || k == "MISO_GUARD_SMOKE" {
			return k
		}
		return strings.ToUpper(prefix) + k[4:]
	})
	s = resourceName.ReplaceAllString(s, prefix+"-$1")
	return strings.NewReplacer("/opt/miso/", "/opt/"+prefix+"/", "/opt/miso ", "/opt/"+prefix+" ", "/usr/local/bin/miso-", "/usr/local/bin/"+prefix+"-", "/run/miso-team", "/run/"+prefix+"-team", "misocontrol", prefix+"control", "miso.conf", prefix+".conf").Replace(s), nil
}

// Rename only the installed package inputs, deepest first, never the Go module.
func (p Profile) renameAssets(build string, paths []string) error {
	for i := len(paths) - 1; i >= 0; i-- {
		path := paths[i]
		dst := filepath.Join(filepath.Dir(path), resourceName.ReplaceAllString(filepath.Base(path), p.prefix()+"-$1"))
		if _, err := os.Lstat(dst); !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("package asset collision: %s", dst)
		}
		if err := os.Rename(path, dst); err != nil {
			return err
		}
	}
	return nil
}
