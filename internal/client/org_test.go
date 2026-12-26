package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestOrgUsage(t *testing.T) {
	for _, bad := range []string{"org deploy", "org build --approve anything", "org status --zone us-east-2a", "org plan --approve anything", "org deploy --approve a --approve b", "org", "org init", "org init --profile p --operator other", "org init --profile p --profile r", "org init --account 123456789012 --operator u@example.net", "org fingerprint --address 100.64.0.1", "org enrollment --dir x", "org fingerprint --dir", "org enrollment --address --dir", "org init --profile p --apply y"} {
		if _, err := parse(strings.Fields(bad)); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
func TestPublicOrgOutputs(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "state", "config")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	_, front := testCert(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	path := filepath.Join(dir, "controller-pins.json")
	write := func(raw string) {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	run := func(command string) (string, error) {
		op, err := parse(append(strings.Fields("org "+command), "--dir", root))
		if err != nil {
			t.Fatal(err)
		}
		var output bytes.Buffer
		err = runOrg(context.Background(), op, &output)
		return output.String(), err
	}
	write(fmt.Sprintf(`{"front":%q,"relay":"public relay"}`, front))
	cert, _ := pem.Decode([]byte(front))
	if got, err := run("fingerprint"); err != nil || got != fmt.Sprintf("%x\n", sha256.Sum256(cert.Bytes)) {
		t.Fatal("fingerprint mismatch", err)
	}
	got, err := run("enrollment --address 100.64.0.1")
	if err != nil {
		t.Fatal(err)
	}
	pin, err := parseEnrollment([]byte(got))
	if err != nil || pin.ServerCA != front || pin.Address != "100.64.0.1:443" {
		t.Fatal("invalid managed pin", err)
	}
	for _, bad := range []string{"10.0.0.1", "100.64.0.1:8443", "a.example.org"} {
		if out, err := run("enrollment --address " + bad); err == nil || out != "" {
			t.Fatal("invalid address", bad)
		}
	}
	for _, bad := range []string{`{}`, `{"front":"oops","relay":"unused"}`, fmt.Sprintf(`{"front":%q,"relay":"unused","secret":"oops"}`, front), fmt.Sprintf(`{"front":%q,"front":%q,"relay":"unused"}`, front, front)} {
		write(bad)
		if out, err := run("fingerprint"); err == nil || out != "" {
			t.Fatal("invalid pin bundle accepted")
		}
	}
}

func TestReadPrecreatedProfileOption(t *testing.T) {
	path := filepath.Join(t.TempDir(), "profile.json")
	for _, v := range []string{"true", "false", `"true"`} {
		raw := `{"account":"987654321098","domain":"demo.example.net","pilot_login":"ops@demo.example.net","primary":"10.123.40.0/24","team":"10.123.41.0/24","precreate_profiles":` + v + "}"
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		profile, err := readProfile(path)
		if (err != nil) != (v == `"true"`) || profile.PrecreateProfiles != (v == "true") {
			t.Fatalf("precreate_profiles=%s err=%v", v, err)
		}
	}
}

func TestOrgSpendInputs(t *testing.T) {
	for _, bad := range []string{
		"spend --dir a --profile b", "spend --month", "spend --month 2024-01 --month 2024-02",
		"spend --days 1", "spend --controller i-123", "spend --seat dev01",
		"spend --days 1 --controller a --guard b --seat c --month 2024-01",
		"spend --days 1 --controller a --guard b --seat c --assignment demo:g1",
		"spend --profile a --profile b", "spend --assignment --month", "spend --approve x",
		"status --assignment s:g1", "status --profile a", "init --month 2024-01", "deploy --approve x --month 2024-01",
	} {
		if _, err := parse(strings.Fields("org " + bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	t.Setenv("AWS_PROFILE", "invalid-do-not-use")
	t.Setenv("HOME", "")
	p := filepath.Join(t.TempDir(), "site.json")
	if err := os.WriteFile(p, []byte(`{"account":"123456789012","domain":"example.org","pilot_login":"ops@example.org","primary":"10.90.40.0/24","team":"10.90.41.0/24"}`), 0600); err != nil {
		t.Fatal(err)
	}
	for args, want := range map[string]string{
		"--days 0 --controller a --guard b --seat c": "--days",
		"--days 8 --controller a --guard b --seat c": "--days",
		"--days 1 --controller i-11111111111111111 --guard i-22222222222222222 --seat a:i-33333333333333333:standard --seat a:i-44444444444444444:standard": "unique",
		"--month 2024-13": "YYYY-MM",
		"--assignment alpha:g1 --assignment alpha:g1": "duplicate",
		"--assignment controller:team":                "ambiguous",
	} {
		op, err := parse(append([]string{"org", "spend", "--profile", p}, strings.Fields(args)...))
		if err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err = runOrg(t.Context(), op, &out); err == nil || !strings.Contains(err.Error(), want) || out.Len() != 0 {
			t.Fatalf("%q: %v, %s", args, err, out.String())
		}
	}
}
