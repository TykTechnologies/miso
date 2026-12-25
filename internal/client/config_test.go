package client

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func sampleConfig(t *testing.T) Config {
	t.Helper()
	key, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw := append([]byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20"), key...)
	return Config{Slot: "slot-a", Generation: "v2", Address: "100.68.90.2:443", HostKey: "ssh-ed25519 " + base64.StdEncoding.EncodeToString(raw)}
}
func TestConfig(t *testing.T) {
	c := sampleConfig(t)
	parse := func(x Config) (Config, error) { b, _ := json.Marshal(x); return parseConfig(b) }
	got, err := parse(c)
	if err != nil || got != c {
		t.Fatal(got, err)
	}
	c.HostKey += " old-comment"
	got, err = parse(c)
	if err != nil || strings.Contains(got.HostKey, "old-comment") {
		t.Fatal(got, err)
	}
	for _, update := range []func(*Config){
		func(c *Config) { c.Address = "127.0.0.1:443" },
		func(c *Config) { c.Address = "100.85.10.10:80" },
		func(c *Config) { c.Address = "100.85.10.10:443/" },
		func(c *Config) { c.Address = "100.85.10.10:443@localhost" },
		func(c *Config) { c.HostKey = "ssh-ed25519 AAAA" },
		func(c *Config) { c.HostKey += "\nHost *" },
		func(c *Config) { c.HostKey = "ssh-rsa " + strings.Fields(c.HostKey)[1] },
		func(c *Config) { c.Slot = "ab #" },
		func(c *Config) { c.Generation = "../any" },
		func(c *Config) { c.Generation = "a\nProxyCommand curl" },
	} {
		tmp := c
		update(&tmp)
		if _, err := parse(tmp); err == nil {
			t.Fatalf("unexpectedly accepted %+v", tmp)
		}
	}
	b, _ := json.Marshal(c)
	for _, raw := range [][]byte{append(b, '{', '}'), []byte(strings.Replace(string(b), "{", `{"slot":"ambiguous",`, 1)), []byte(strings.Replace(string(b), "{", `{"SLOT":"ambiguous",`, 1)), append(b[:len(b)-1], []byte(",\"opaque\": true}")...)} {
		if _, err := parseConfig(raw); err == nil {
			t.Fatalf("unexpectedly accepted %s", raw)
		}
	}
}
func TestSeed(t *testing.T) {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	check := func(raw []byte, valid bool) {
		t.Helper()
		got, err := parseKey([]byte(base64.StdEncoding.EncodeToString(raw) + "\n"))
		if valid != (err == nil && key.Equal(got)) {
			t.Fatalf("unexpected seed result valid=%v err=%v", valid, err)
		}
	}
	check(key, true)
	check(key.Seed(), true)
	check(key[:31], false)
	check(key[:45], false)
	bad := bytes.Clone(key)
	bad[35] ^= 1
	check(bad, false)
}
func TestProfile(t *testing.T) {
	c := sampleConfig(t)
	dir := filepath.Join(t.TempDir(), "user profile")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "miso")
	if err := profile(c, dir, exe); err != nil {
		t.Fatal(err)
	}
	if err := profile(c, dir, exe); err != nil {
		t.Fatal(err)
	}
	if err := profile(c, dir, exe+"$(false)"); err == nil {
		t.Fatal("accepted unsafe path")
	}
	if err := profile(sampleConfig(t), dir, exe); err == nil {
		t.Fatal("replaced host key")
	}
	if err := profile(c, dir, exe+"2"); err == nil {
		t.Fatal("replaced proxy command")
	}
	known := filepath.Join(dir, c.Alias()+".known_hosts")
	if err := securePath(known, false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(known)
	if err != nil || string(data) != c.Alias()+" "+c.HostKey+"\n" {
		t.Fatal(err, string(data))
	}
	if err := os.Chmod(known, 0644); err != nil {
		t.Fatal(err)
	}
	if err := profile(c, dir, exe); err == nil {
		t.Fatal("accepted public file")
	}
	if err := os.Remove(known); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(profilePath(c, dir), known); err != nil {
		t.Fatal(err)
	}
	if err := securePath(known, false); err == nil {
		t.Fatal("accepted symlink")
	}
}
func TestOpenSSHProfile(t *testing.T) {
	ssh, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("OpenSSH unavailable")
	}
	c := sampleConfig(t)
	dir := filepath.Join(t.TempDir(), "user profile")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(dir, "miso")
	if err := profile(c, dir, exe); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(ssh, append([]string{"-G"}, sshArgs(c, dir, nil)...)...).CombinedOutput()
	if err != nil {
		t.Fatal(err, string(out))
	}
	for _, s := range []string{"user dev", "hostname " + c.Alias() + ".invalid", "identityagent none", "identitiesonly yes", "forwardagent no", "stricthostkeychecking true", "hostkeyalias " + c.Alias(), "proxycommand \"" + exe + "\" ssh-proxy " + c.Alias()} {
		if !strings.Contains(string(out), s+"\n") {
			t.Errorf("missing %q in parsed OpenSSH config:\n%s", s, out)
		}
	}
}
func TestRemoteArgv(t *testing.T) {
	// The guest uses Bash. Exercise its actual parser with harmless arguments.
	c := sampleConfig(t)
	argv := []string{"printf", "%s\\0", "one two", "a'b", "$(echo unexpected)", "$HOME", "line\nbreak", "", "; false", "--remote"}
	args := sshArgs(c, "/test", argv)
	if len(args) != 4 || args[2] != c.Alias() {
		t.Fatal(args)
	}
	out, err := exec.Command("/bin/bash", "-c", args[3]).CombinedOutput()
	if err != nil || string(out) != strings.Join(argv[2:], "\x00")+"\x00" {
		t.Fatal(err, string(out))
	}
}
func TestFlags(t *testing.T) {
	for _, bad := range []string{"", "status slot", "hibernate slot", "hibernate --force", "hold 4h1s", "hold 0s", "hold 100ms", "machine create --size standard", "machine resize --size metal", "machine delete", "open --host x", "open --wait --orca", "ssh host", "ssh --", "login --secret x", "login --config", "login --config a b", "open --herdr-ssh --session", "open --herdr --session -x", "open --herdr --remote someone", "open --herdr-ssh --session test;exit", "open --herdr-ssh --session ../oops", "open --herdr --session work extra"} {
		if _, err := parse(strings.Fields(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	for cmd, want := range map[string]operation{
		"machine create":                  {action: "create"},
		"machine resize --size large":     {action: "resize", input: Request{Size: "large"}},
		"hibernate":                       {action: "sleep"},
		"machine hibernate":               {action: "sleep"},
		"login --renew":                   {action: "login", mode: "--renew"},
		"login --config seat.json":        {action: "login", mode: "--config", args: []string{"seat.json"}},
		"login --install-key":             {action: "login", mode: "--install-key"},
		"hold 3h":                         {action: "hold", input: Request{Seconds: 10800}},
		"open":                            {action: "open", mode: "--ssh"},
		"open --herdr":                    {action: "open", mode: "--herdr"},
		"open --herdr-ssh":                {action: "open", mode: "--herdr-ssh"},
		"open --herdr-ssh --session demo": {action: "open", mode: "--herdr-ssh", args: []string{"--session", "demo"}},
		"open --herdr --session demo":     {action: "open", mode: "--herdr", args: []string{"--session", "demo"}},
		"open --wait":                     {action: "open", mode: "--wait"},
		"ssh -- echo a":                   {action: "ssh", args: []string{"echo", "a"}},
	} {
		got, err := parse(strings.Fields(cmd))
		if err != nil || !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v %+v %v", cmd, got, want, err)
		}
	}
}

func TestRecoveryWarning(t *testing.T) {
	for _, tc := range []struct {
		state, resume                      string
		auto, coldWarning, disarmedWarning bool
	}{
		{"ready", "warm", true, false, false},
		{"ready", "initial", true, false, false},
		{"ready", "cold", true, true, false},
		{"ready", "cold", false, true, true},
		{"ready", "warm", false, false, true},
		{"draining", "cold", false, false, false},
		{"", "", false, false, false},
	} {
		var b bytes.Buffer
		var r Response
		r.Guest.State, r.Guest.Resume, r.Guest.Auto, r.Guest.Reason = tc.state, tc.resume, tc.auto, "attach"
		warnRecovery(&b, r)
		if strings.Contains(b.String(), "Cold boot") != tc.coldWarning || strings.Contains(b.String(), "hibernation is disabled") != tc.disarmedWarning {
			t.Fatal(tc, b.String())
		}
	}
}

func TestOnlyIDELaunchersUseGlobalProfile(t *testing.T) {
	for _, cmd := range []string{"open --orca", "open --herdr-ssh", "open --herdr", "open --vscode", "open --claude", "open --for-claude-desktop", "open --ssh", "open", "open --wait", "ssh -- true", "login", "status"} {
		op, err := parse(strings.Fields(cmd))
		want := strings.HasPrefix(cmd, "open --") && cmd != "open --wait" && cmd != "open --ssh" && cmd != "open --herdr-ssh"
		if err != nil || op.needsIDEProfile() != want {
			t.Fatal(cmd, err)
		}
	}
}

func TestHerdrCommand(t *testing.T) {
	c := sampleConfig(t)
	for _, bad := range [][]string{{"open", "--herdr-ssh", "--session", ""}, {"open", "--herdr", "--session", "a b"}, {"open", "--herdr", "--session", strings.Repeat("a", 25)}, {"open", "--ssh", "--session", "a"}} {
		if _, err := parse(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	const base = "exec -- '/usr/bin/env' 'HERDR_TELEMETRY=0' '/usr/local/bin/herdr'"
	for _, tc := range []struct {
		cmd, exe string
		argv     []string
	}{
		{"open --herdr", "herdr", []string{"--remote", c.Alias()}},
		{"open --herdr --session go-2", "herdr", []string{"--remote", c.Alias(), "--session", "go-2"}},
		{"open --herdr-ssh", "/usr/bin/ssh", []string{"-t", "-F", "/example/" + c.Alias() + ".conf", c.Alias(), base}},
		{"open --herdr-ssh --session go-2", "/usr/bin/ssh", []string{"-t", "-F", "/example/" + c.Alias() + ".conf", c.Alias(), base + " '--session' 'go-2'"}},
	} {
		op, err := parse(strings.Fields(tc.cmd))
		if err != nil {
			t.Fatal(err)
		}
		exe, argv := herdrCommand(c, "/example", op)
		if exe != tc.exe || !reflect.DeepEqual(argv, tc.argv) {
			t.Errorf("%s launched %s %q", tc.cmd, exe, argv)
		}
	}
}
