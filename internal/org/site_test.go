package org

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/probelabs/miso/internal/deployment"
)

func namedFleet() Profile {
	p := sample
	p.Namespace = "acme"
	p.AccountLabel = "Acme Sandbox"
	p.PrimaryHost = "acme-primary"
	p.PilotHost = "acme-pilot"
	p.BrontoEU = true
	p.OriginalInstance = "i-11111111111111111"
	p.IsolatedInstance = "i-22222222222222222"
	return p
}

func TestPreparedProfilesOptIn(t *testing.T) {
	p := sample
	src := "PRECREATE_PROFILES = False"
	for _, enabled := range []bool{false, true} {
		p.PrecreateProfiles = enabled
		got, err := p.renderSite("tools/team_templates.py", src)
		if err != nil || (got == "PRECREATE_PROFILES = True") != enabled {
			t.Fatal(got, err)
		}
	}
}

func TestFleetSettings(t *testing.T) {
	p := namedFleet()
	if err := p.validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []func(*Profile){
		func(x *Profile) { x.Namespace = "../other" },
		func(x *Profile) { x.Namespace = "demo\n" },
		func(x *Profile) { x.AccountLabel = "x: y" },
		func(x *Profile) { x.PrimaryHost = x.PilotHost },
		func(x *Profile) { x.PilotHost = "miso-team" },
		func(x *Profile) { x.IsolatedInstance = x.OriginalInstance },
		func(x *Profile) { x.IsolatedInstance = "i-123" },
	} {
		q := p
		bad(&q)
		if q.validate() == nil {
			t.Fatal("accepted invalid fleet settings")
		}
	}
	if _, err := p.renderSite("tools/team_infra.py", ""); err == nil {
		t.Fatal("missing setting accepted")
	}
	if _, err := p.renderSite("tools/selfservice.py", "ORIGINAL_INSTANCE = None\nORIGINAL_INSTANCE = None\nISOLATED_INSTANCE = None"); err == nil {
		t.Fatal("duplicate setting accepted")
	}
	f, token, err := plan(p, "")
	if err != nil || f.Stack != "acme-workstations-foundation-miso" {
		t.Fatal(err, f.Stack)
	}
	if _, err = Foundation(t.Context(), p, "deploy", "", token); err == nil || !strings.Contains(err.Error(), "existing fleet") {
		t.Fatal("allowed deployment on existing fleet", err)
	}
}

func TestModuleInputs(t *testing.T) {
	if _, err := os.Stat("../../../module.txt"); err == nil {
		raw, err := os.ReadFile("../../../profile.json")
		if err != nil {
			t.Fatal(err)
		}
		var p Profile
		if err = json.Unmarshal(raw, &p); err != nil {
			t.Fatal(err)
		}
		if err = CheckWorkspace("../../..", p); err != nil {
			t.Fatal(err)
		}
		if deployment.Account != p.Account || deployment.Domain != p.Domain || deployment.ControllerName != p.prefix()+"-controller" || deployment.GuestName != p.prefix()+"-guest" || deployment.TeamNetwork+".0/24" != p.Team {
			t.Fatal("compiled deployment differs from operator profile")
		}
		if _, err = os.Stat("../../packaging/guest/" + deployment.GuestName + ".service"); err != nil {
			t.Fatal(err)
		}
		return
	}
	p := namedFleet()
	cases := map[string][]string{
		"internal/deployment/defaults.go":    {"acme-controller", "acme-guest", "acme-primary", "acme-pilot", "miso-team", "ACME_OTLP_CONFIG_FILE", "acme-dev-workstations"},
		"tools/team_infra.py":                {"BRONTO_EU = True", "acme-workstations-team-network"},
		"tools/selfservice.py":               {p.OriginalInstance, p.IsolatedInstance},
		"infra/aws/workstation.yaml":         {"in Acme Sandbox.", "AcmeWorkstation", "acme-workstations-"},
		"packaging/controller/install.sh":    {"acme-dev-workstations", "ACME_OTLP_CONFIG_FILE", "/opt/acme-controller/miso controller serve"},
		"packaging/guest/miso-guest.service": {"/usr/local/bin/miso guest serve", "acme-guest"},
	}
	for path, expected := range cases {
		raw, err := os.ReadFile(filepath.Join("../..", path))
		if err != nil {
			t.Fatal(err)
		}
		if got, err := sample.renderSite(path, string(raw)); err != nil || got != string(raw) {
			t.Fatalf("default profile changed %s", path)
		}
		got, err := p.renderSite(path, string(raw))
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range expected {
			if !strings.Contains(got, v) {
				t.Errorf("missing %s in %s", v, path)
			}
		}
	}
}
