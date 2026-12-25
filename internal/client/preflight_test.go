package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Always supply -F fixtures on both sides. Never evaluate ~/.ssh/config or
// a system-wide Match exec while testing the client's launch checks.
func TestIDEPreflight(t *testing.T) {
	if _, err := os.Stat("/usr/bin/ssh"); os.IsNotExist(err) {
		t.Skip("system OpenSSH unavailable")
	}
	dir := filepath.Join(t.TempDir(), "profile with spaces")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	c := sampleConfig(t)
	if err := profile(c, dir, filepath.Join(dir, "miso")); err != nil {
		t.Fatal(err)
	}
	inc := "Include \"" + profilePath(c, dir) + "\"\n"
	conf := filepath.Join(dir, "ide-config")
	for _, tc := range []struct{ name, body, mismatch string }{
		{"include", inc, ""},
		{"harmless defaults", inc + "Host *\n  ServerAliveInterval 30\n", ""},
		{"unrelated host", inc + "Host unrelated\n  IdentityFile /other/key\n", ""},
		{"missing include", "Host *\n  ServerAliveInterval 30\n", "hostname"},
		{"wrong host", "Host *\n HostName stale.invalid\n" + inc, "hostname"},
		{"stale proxy", "Host *\n ProxyCommand /stale/secret-proxy\n" + inc, "proxycommand"},
		{"different host key", "Host *\n HostKeyAlias stale\n" + inc, "hostkeyalias"},
		{"unpinned keys", "Host *\n StrictHostKeyChecking no\n" + inc, "stricthostkeychecking"},
		{"wrong trust file", "Host *\n UserKnownHostsFile /dev/null\n" + inc, "userknownhostsfile"},
		{"extra identity before", "Host *\n IdentityFile /other/key\n" + inc, "identityfile"},
		{"extra identity after", inc + "Host *\n IdentityFile /other/key\n", "identityfile"},
		{"extra certificate", inc + "Host *\n CertificateFile /other/cert\n", "certificatefile"},
		{"agent forwarded", "Host *\n ForwardAgent yes\n" + inc, "forwardagent"},
		{"control socket", "Host *\n ControlPath /tmp/other\n" + inc, "controlpath"},
		{"remote forward", inc + "Host *\n RemoteForward 12345 localhost:12345\n", "remoteforward"},
		{"override command", inc + "Host *\n RemoteCommand echo stale\n", "remotecommand"},
		{"bad configuration", "InvalidConfigurationOption yes\n", "ssh -G"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(conf, []byte(tc.body), 0600); err != nil {
				t.Fatal(err)
			}
			err := compareIDEProfile(c, dir, conf)
			if tc.mismatch == "" {
				if err != nil {
					t.Fatal(err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.mismatch) || strings.Contains(err.Error(), "secret-proxy") {
				t.Fatalf("expected sanitized mismatch for %s, got %v", tc.mismatch, err)
			}
		})
	}
}
