package org

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/mod/sumdb/dirhash"
)

var sample = Profile{Account: "987654321098", Domain: "dev.example.net", Operator: "operator@dev.example.net", Primary: "10.90.41.0/24", Team: "10.90.40.0/24"}

func TestProfile(t *testing.T) {
	if err := sample.validate(); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []func(*Profile){
		func(p *Profile) { p.Account = "123" },
		func(p *Profile) { p.Operator = "bad@other.net" },
		func(p *Profile) { p.Operator = "line\nfeed@dev.example.net" },
		func(p *Profile) { p.Domain = "org..test"; p.Operator = "user@org..test" },
		func(p *Profile) { p.Domain = "x.y\n"; p.Operator = "user@x.y\n" },
		func(p *Profile) { p.Team = p.Primary },
		func(p *Profile) { p.Team = "10.3.0.0/16" },
		func(p *Profile) { p.Team = "10.3.0.1/24" },
		func(p *Profile) { p.Primary = "172.16.0.0/24" },
	} {
		p := sample
		bad(&p)
		if p.validate() == nil {
			t.Errorf("accepted %#v", p)
		}
	}
}

func TestStageVerifiedModule(t *testing.T) {
	src, out := t.TempDir(), t.TempDir()
	ref := modulePath + "@v0.0.1"
	for _, folder := range []string{"internal", "image", "infra", "tools", "packaging"} {
		if err := os.Mkdir(filepath.Join(src, folder), 0700); err != nil {
			t.Fatal(err)
		}
	}
	name := filepath.Join("internal", "test.go")
	before := "10.90.40 10.90.41 pilot@example.org 123456789012 example[.]org"
	if err := os.WriteFile(filepath.Join(src, name), []byte(before), 0400); err != nil {
		t.Fatal(err)
	}
	sum, err := dirhash.HashDir(src, ref, dirhash.Hash1)
	if err != nil {
		t.Fatal(err)
	}
	if err = stage(out, src, ref, sum, sample); err != nil {
		t.Fatal(err)
	}
	content := func(path string) string {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if s := content(filepath.Join(out, "build", name)); s != "10.90.41 10.90.40 operator@dev.example.net 987654321098 dev[.]example[.]net" {
		t.Fatal(s)
	}
	if content(filepath.Join(src, name)) != before {
		t.Fatal("changed module cache")
	}
	if !strings.Contains(content(filepath.Join(out, "module.txt")), sum) {
		t.Fatal("missing module record")
	}
	if err := CheckWorkspace(out, sample); err != nil {
		t.Fatal(err)
	}
	changed := sample
	changed.Account = "555555555555"
	if CheckWorkspace(out, changed) == nil {
		t.Fatal("accepted edited profile")
	}
	if stage(out, src, ref, sum, sample) == nil {
		t.Fatal("replaced existing build")
	}
	if stage(t.TempDir(), src, ref, "wrong", sample) == nil {
		t.Fatal("ignored checksum mismatch")
	}
	if err := os.Symlink(filepath.Join(src, name), filepath.Join(src, "shortcut")); err != nil {
		t.Fatal(err)
	}
	if stage(t.TempDir(), src, ref, sum, sample) == nil {
		t.Fatal("copied a symlink")
	}
}
