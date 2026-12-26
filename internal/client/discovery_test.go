package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/key"
	"tailscale.com/types/views"
)

type discoveryFixture struct {
	st      *ipnstate.Status
	peer    *ipnstate.PeerStatus
	target  string
	changed func()
}

func taggedFixture(t *testing.T) *discoveryFixture {
	t.Helper()
	_, st, _, _ := shareFixture(t)
	peer := st.Peer[key.NodePublic{}]
	tags := views.SliceOf([]string{controllerTag})
	peer.Tags = &tags
	return &discoveryFixture{st: st, peer: peer}
}
func (f *discoveryFixture) Status(context.Context) (*ipnstate.Status, error) { return f.st, nil }
func (f *discoveryFixture) DialTCP(ctx context.Context, host string, port uint16) (net.Conn, error) {
	if host != "100.68.90.2" || port != 8443 {
		return nil, errors.New("unexpected dial")
	}
	if f.changed != nil {
		f.changed()
	}
	return (&net.Dialer{}).DialContext(ctx, "tcp", f.target)
}

func TestDiscoverySelection(t *testing.T) {
	f := taggedFixture(t)
	if d, err := chooseController(f.st, "org"); err != nil || !d.Tagged || d.Address != "100.68.90.2:443" {
		t.Fatal(d, err)
	}
	if _, err := chooseController(f.st, "different"); err == nil {
		t.Fatal("wrong tailnet")
	}
	f.peer.Tags = nil
	f.peer.DNSName = "miso-team.private.ts.net."
	if d, err := chooseController(f.st, ""); err != nil || d.Tagged {
		t.Fatal(d, err)
	}
	if _, err := chooseController(f.st, "org"); err == nil {
		t.Fatal("automatic trust by name")
	}
	for name, change := range map[string]func(*discoveryFixture){
		"duplicate even if offline": func(f *discoveryFixture) {
			other := *f.peer
			other.ID = "other"
			other.Online = false
			f.st.Peer[key.NewNode().Public()] = &other
		},
		"no tag and wrong DNS": func(f *discoveryFixture) { f.peer.Tags = nil; f.peer.HostName = "miso-team" },
		"other tag": func(f *discoveryFixture) {
			tags := views.SliceOf([]string{"tag:other"})
			f.peer.Tags = &tags
			f.peer.DNSName = "miso-team.private.ts.net."
		},
		"no netmap":        func(f *discoveryFixture) { f.peer.InNetworkMap = false },
		"shared":           func(f *discoveryFixture) { f.peer.ShareeNode = true },
		"expired":          func(f *discoveryFixture) { f.peer.Expired = true },
		"offline":          func(f *discoveryFixture) { f.peer.Online = false },
		"tagged developer": func(f *discoveryFixture) { f.st.Self.Tags = f.peer.Tags },
		"wrong namespace":  func(f *discoveryFixture) { f.peer.DNSName = "miso-team.other.ts.net." },
		"unidentified":     func(f *discoveryFixture) { f.st.CurrentTailnet.StableID = "" },
		"wrong IP":         func(f *discoveryFixture) { f.peer.TailscaleIPs = []netip.Addr{netip.MustParseAddr("127.0.0.1")} },
	} {
		t.Run(name, func(t *testing.T) {
			f := taggedFixture(t)
			change(f)
			if _, err := chooseController(f.st, ""); err == nil {
				t.Fatal("unexpected controller")
			}
		})
	}
}
func TestDiscoverPeer(t *testing.T) {
	for _, tc := range []struct {
		name      string
		usage     x509.ExtKeyUsage
		life      time.Duration
		switchNet bool
	}{
		{"valid", x509.ExtKeyUsageServerAuth, time.Hour, false},
		{"expired", x509.ExtKeyUsageServerAuth, -time.Minute, false},
		{"wrong purpose", x509.ExtKeyUsageClientAuth, time.Hour, false},
		{"changed tailnet", x509.ExtKeyUsageServerAuth, time.Hour, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, ca := testCert(t, tc.usage, time.Now().Add(tc.life))
			server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("discovery must not send a request") }))
			server.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS13, ClientAuth: tls.RequireAnyClientCert}
			server.StartTLS()
			defer server.Close()
			f := taggedFixture(t)
			f.target = server.Listener.Addr().String()
			if tc.switchNet {
				f.changed = func() { f.st.CurrentTailnet.StableID = "changed" }
			}
			d, c, err := discover(t.Context(), f, "")
			if tc.name != "valid" {
				if err == nil {
					t.Fatal("accepted")
				}
				return
			}
			if err != nil || !d.Tagged || c.ServerCA != ca || d.SHA256 != fmt.Sprintf("%x", sha256.Sum256(cert.Certificate[0])) {
				t.Fatal(d, err)
			}
		})
	}
}
func TestDiscoveryConsentAndRetry(t *testing.T) {
	f := taggedFixture(t)
	d, err := chooseController(f.st, "org")
	if err != nil {
		t.Fatal(err)
	}
	d.SHA256 = strings.Repeat("a", 64)
	for _, tc := range []struct {
		tagged bool
		answer string
		ok     bool
	}{
		{true, "yes\n", true}, {true, "", false}, {true, "\n", false}, {true, "y\n", false},
		{false, "yes\n", false}, {false, d.SHA256 + "\n", true}, {false, "no\n", false},
	} {
		candidate := d
		candidate.Tagged = tc.tagged
		if (candidate.confirm(strings.NewReader(tc.answer), io.Discard) == nil) != tc.ok {
			t.Errorf("unexpected approval: %v", tc)
		}
	}
	dir := filepath.Join(t.TempDir(), "work")
	denied := errors.New("declined")
	if !errors.Is(d.remember(dir, func() error { return denied }), denied) {
		t.Fatal("decline")
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
		t.Fatal("wrote after decline")
	}
	if err := d.remember(dir, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	noPrompt := func() error { t.Fatal("unexpected prompt"); return denied }
	if err := d.remember(dir, noPrompt); err != nil {
		t.Fatal(err)
	}
	legacy := d
	legacy.Tagged = false
	before := filepath.Join(t.TempDir(), "before")
	if err := legacy.remember(before, func() error { return nil }); err != nil {
		t.Fatal(err)
	}
	if err := d.remember(before, noPrompt); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*discovery){
		func(d *discovery) { d.SHA256 = "different" }, func(d *discovery) { d.NodeID = "other" }, func(d *discovery) { d.TailnetID = "other" },
		func(d *discovery) { d.Tagged = false }, func(d *discovery) { d.Address = "100.68.90.3:443" },
	} {
		changed := d
		change(&changed)
		if changed.remember(dir, noPrompt) == nil {
			t.Fatal("replaced controller")
		}
	}
}
func TestDiscoveryCLI(t *testing.T) {
	for _, bad := range []string{"--trust=tailnet", "--tailnet=abc", "--trust=tailnet --tailnet=", "--trust=managed --tailnet=net", "--trust=tailnet --trust=tailnet --tailnet=net", "--yes", "--insecure"} {
		if _, err := parse(strings.Fields("machine create " + bad)); err == nil {
			t.Fatal(bad)
		}
	}
	op, err := parse(strings.Fields("machine create --tailnet=org --trust=tailnet"))
	if err != nil || op.mode != "tailnet" || op.args[0] != "org" {
		t.Fatal(err)
	}
	if _, err := enrollmentConfig(t.Context(), t.TempDir(), "{}", op); err == nil || !strings.Contains(err.Error(), "controller") {
		t.Fatal("malformed managed config fell through", err)
	}
}

func TestInteractiveFirstOpen(t *testing.T) {
	for _, args := range []string{"open", "open --ssh", "open --wait", "open --for-claude-desktop", "open --herdr-ssh", "open --orca", "open --vscode", "open --herdr", "open --claude", "status", "machine create", "ssh -- true", "ssh-proxy assigned", "config show", "share 8080", "hibernate"} {
		op, err := parse(strings.Fields(args))
		if err != nil {
			t.Fatal(args, err)
		}
		expected := args == "open" || args == "open --ssh"
		if op.interactiveOpen(true) != expected || op.interactiveOpen(false) {
			t.Errorf("unexpected enrollment eligibility: %s", args)
		}
	}
}

func TestManagedOpenConsent(t *testing.T) {
	_, cert := testCert(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	pin := fmt.Sprintf(`{"address":"100.64.0.1:443","server_ca_pem":%q}`, cert)
	for _, answer := range []string{"no\n", "yes", "\n", "y\n", "yes\n"} {
		t.Run(fmt.Sprintf("%q", answer), func(t *testing.T) {
			r, w, err := os.Pipe()
			if err != nil {
				t.Fatal(err)
			}
			defer r.Close()
			if _, err = w.WriteString(answer); err != nil {
				t.Fatal(err)
			}
			w.Close()
			old := os.Stdin
			os.Stdin = r
			defer func() { os.Stdin = old }()
			dir := t.TempDir()
			c, err := enrollmentConfig(t.Context(), dir, pin, operation{action: "open", mode: "--ssh"})
			if (err == nil) != (answer == "yes\n") || (err == nil && c.ServerCA != cert) {
				t.Fatal("unexpected managed open consent", err)
			}
			if files, err := os.ReadDir(dir); err != nil || len(files) != 0 {
				t.Fatal("unexpected write before enrollment")
			}
			if _, err := enrollmentConfig(t.Context(), dir, pin, operation{action: "create", mode: "managed"}); err != nil {
				t.Fatal("explicit managed create must stay unattended", err)
			}
		})
	}
}
