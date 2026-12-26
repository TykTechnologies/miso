package client

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestHelpDiscovery(t *testing.T) {
	t.Setenv("HOME", "")
	var out bytes.Buffer
	if err := printHelp(&out, "", true); err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Schema   int           `json:"schema_version"`
		Commands []commandHelp `json:"commands"`
	}
	if err := json.Unmarshal(out.Bytes(), &catalog); err != nil || catalog.Schema != 1 {
		t.Fatal(err, out.String())
	}
	want := strings.Split("status|login|controller serve|guest serve|guest run|guard serve|org init|org build|org plan|org deploy|org status|org spend|org fingerprint|org enrollment|machine discover|machine create|machine resize|machine hibernate|open|ssh|share|hibernate|hold|config edit|config sync|config validate|config show|config set|ssh-proxy", "|")
	for _, c := range catalog.Commands {
		index := slices.Index(want, c.Path)
		if index < 0 || !strings.HasPrefix(c.Syntax, c.Path) || c.Requires == "" || c.Output == "" || c.Summary == "" || len(c.Examples) == 0 || len(c.Effects) == 0 {
			t.Fatalf("missing or duplicated command information for %q", c.Path)
		}
		if c.Path == "open" && (!slices.Contains(c.Effects, "may-create-billable-vm") || !strings.Contains(c.Requires, "interactive")) {
			t.Fatal("missing first-open consent information")
		}
		want = slices.Delete(want, index, index+1)
		for _, e := range c.Examples {
			if _, err := parse(strings.Fields(e)); err != nil {
				t.Errorf("%s: %v", e, err)
			}
		}
		for _, form := range []string{c.Path + " --help", c.Path + " -h", "help " + c.Path, "help " + c.Path + " --json", c.Path + " --help --json", "help --json " + c.Path} {
			path, machine, ok := helpTopic(strings.Fields(form))
			if !ok || path != c.Path || machine != strings.Contains(form, "--json") {
				t.Fatal(form)
			}
			out.Reset()
			if err := printHelp(&out, path, machine); err != nil {
				t.Fatal(err)
			}
			if machine != json.Valid(out.Bytes()) || !strings.Contains(out.String(), c.Syntax) {
				t.Fatal(form, out.String())
			}
			for key := range c.Flags {
				if !strings.Contains(out.String(), key) {
					t.Fatal(key, form)
				}
			}
		}
	}
	if len(want) > 0 {
		t.Fatal(want)
	}
	for _, path := range []string{"", "config", "machine", "org", "guest"} {
		out.Reset()
		if err := printHelp(&out, path, false); err != nil || !strings.Contains(out.String(), "--help") {
			t.Fatal(path, out.String(), err)
		}
	}
	out.Reset()
	if printHelp(&out, "unexpected", true) == nil || !json.Valid(out.Bytes()) {
		t.Fatal(out.String())
	}
	if path, _, ok := helpTopic(strings.Fields("config set idle-timeout --help")); !ok || path != "config set" {
		t.Fatal(path)
	}
	if printHelp(&out, "unknown", false) == nil {
		t.Fatal("unknown command accepted")
	}
}

func TestHelpNeverInterceptsRemoteArgv(t *testing.T) {
	for _, args := range []string{"guest run -- git --help", "guest run -- program --json", "ssh -- git --help", "ssh -- help", "ssh -- myapp -h", "ssh -- tool --help --json", "ssh -- tool --json", "machine resize --size memory", "open --wait", "config validate"} {
		if _, _, ok := helpTopic(strings.Fields(args)); ok {
			t.Fatal(args)
		}
	}
}
