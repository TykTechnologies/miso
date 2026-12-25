package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
)

func TestShareArguments(t *testing.T) {
	for _, port := range []string{"1", "3000", "65535"} {
		if op, err := parse([]string{"share", port}); err != nil || op.action != "share" || op.mode != port || len(op.args) != 0 {
			t.Errorf("rejected port %s", port)
		}
	}
	if op, err := parse([]string{"share", "3000", "--http"}); err != nil || op.action != "share" || op.mode != "3000" || len(op.args) != 1 || op.args[0] != "--http" {
		t.Fatal("explicit HTTP flag did not reach share")
	}
	for _, arg := range []string{"", "0", "-1", "+1", "080", "65536", "3.5", "localhost:80", "80 --public", "80 --http --http", "--http 80", "--bg", "https://site.invalid"} {
		if _, err := parse(append([]string{"share"}, strings.Fields(arg)...)); err == nil {
			t.Errorf("accepted %q", arg)
		}
	}

	// -G evaluates only the temporary Miso profile and opens no connection.
	if _, err := os.Stat("/usr/bin/ssh"); os.IsNotExist(err) {
		t.Skip("OpenSSH unavailable")
	}
	c, dir := sampleConfig(t), t.TempDir()
	if err := profile(c, dir, filepath.Join(dir, "miso")); err != nil {
		t.Fatal(err)
	}
	args := shareArgs(c, dir, "/tmp/example/ssh", "3000")
	out, err := exec.Command("/usr/bin/ssh", append([]string{"-G"}, args...)...).Output()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{"exitonforwardfailure yes", "sessiontype none", "localforward /tmp/example/ssh [127.0.0.1]:3000", "hostkeyalias " + c.Alias()} {
		if !strings.Contains(string(out), line+"\n") {
			t.Errorf("missing %q", line)
		}
	}
}

// Exercise the actual LocalClient JSON protocol without consulting the Mac's
// daemon, login state or credentials.
type shareTransport func(*http.Request) (*http.Response, error)

func (f shareTransport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func shareFixture(t *testing.T) (*local.Client, *ipnstate.Status, *apitype.WhoIsResponse, netip.Addr) {
	t.Helper()
	addr := netip.MustParseAddr("100.68.90.2")
	st := &ipnstate.Status{
		BackendState: "Running", HaveNodeKey: true,
		CurrentTailnet: &ipnstate.TailnetStatus{StableID: "org", MagicDNSEnabled: true, MagicDNSSuffix: "private.ts.net"},
		Self:           &ipnstate.PeerStatus{ID: "mac", Online: true, UserID: 2, DNSName: "laptop.private.ts.net."},
		CertDomains:    []string{"laptop.private.ts.net"},
		User:           map[tailcfg.UserID]tailcfg.UserProfile{2: {ID: 2, LoginName: "me@example.org"}},
		Peer:           map[key.NodePublic]*ipnstate.PeerStatus{{}: {ID: "controller", InNetworkMap: true, Online: true, DNSName: "controller.private.ts.net.", TailscaleIPs: []netip.Addr{addr}}},
	}
	peer := &apitype.WhoIsResponse{
		Node:        &tailcfg.Node{StableID: "viewer", User: 3, KeyExpiry: time.Now().Add(time.Hour)},
		UserProfile: &tailcfg.UserProfile{ID: 3, LoginName: "viewer@example.org"},
	}
	lc := &local.Client{OmitAuth: true, Transport: shareTransport(func(r *http.Request) (*http.Response, error) {
		w := httptest.NewRecorder()
		switch r.URL.Path {
		case "/localapi/v0/status":
			json.NewEncoder(w).Encode(st)
		case "/localapi/v0/whois":
			if r.URL.Query().Get("proto") != "tcp" || r.URL.Query().Get("addr") != "100.64.3.4" {
				w.WriteHeader(404)
			} else {
				json.NewEncoder(w).Encode(peer)
			}
		default:
			t.Errorf("unexpected LocalAPI call %s", r.URL.Path)
			w.WriteHeader(500)
		}
		return w.Result(), nil
	})}
	return lc, st, peer, addr
}

func TestShareNetwork(t *testing.T) {
	for name, change := range map[string]func(*ipnstate.Status){
		"logged out":      func(s *ipnstate.Status) { s.BackendState = "NeedsLogin" },
		"unknown profile": func(s *ipnstate.Status) { s.User = nil },
		"no MagicDNS":     func(s *ipnstate.Status) { s.CurrentTailnet.MagicDNSEnabled = false },
		"no HTTPS":        func(s *ipnstate.Status) { s.CertDomains = nil },
		"wrong address": func(s *ipnstate.Status) {
			s.Peer[key.NodePublic{}].TailscaleIPs[0] = netip.MustParseAddr("100.68.90.20")
		},
		"shared controller":  func(s *ipnstate.Status) { s.Peer[key.NodePublic{}].AltSharerUserID = 5 },
		"foreign controller": func(s *ipnstate.Status) { s.Peer[key.NodePublic{}].DNSName = "controller.other.ts.net." },
	} {
		t.Run(name, func(t *testing.T) {
			lc, st, _, addr := shareFixture(t)
			change(st)
			if _, err := shareNetwork(t.Context(), lc, addr, false); err == nil {
				t.Fatal("accepted invalid network")
			}
		})
	}
}

func TestShareHTTP(t *testing.T) {
	t.Run("https", func(t *testing.T) { testShareHTTP(t, false, "https", "laptop.private.ts.net") })
	t.Run("http", func(t *testing.T) { testShareHTTP(t, true, "http", "laptop.private.ts.net:8080") })
}

func testShareHTTP(t *testing.T, plainHTTP bool, scheme, authority string) {
	lc, st, p, addr := shareFixture(t)
	if plainHTTP {
		st.CertDomains = nil
		if _, err := shareNetwork(t.Context(), lc, addr, false); err == nil || !strings.Contains(err.Error(), "--http") {
			t.Fatal("missing explicit HTTP opt-in guidance")
		}
	}
	id, err := shareNetwork(t.Context(), lc, addr, plainHTTP)
	if err != nil {
		t.Fatal(err)
	}

	// A private local socket stands in for the SSH forward.
	dir, err := os.MkdirTemp("/tmp", "miso-test-")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "ssh")
	ln, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "127.0.0.1:3000" || r.RequestURI != "/app?x=1" || r.Header.Get("Tailscale-User-Login") != "" ||
			r.Header.Get("X-Forwarded-Host") != authority || r.Header.Get("X-Forwarded-Proto") != scheme {
			t.Error("invalid forwarded request")
		}
		w.WriteHeader(204)
	})}
	defer srv.Close()
	go srv.Serve(ln)
	handler := id.handler(lc, socket, "3000", "/private")
	check := func(remote, host string, want int) {
		t.Helper()
		r := httptest.NewRequest("GET", "/private/app?x=1", nil)
		r.Host, r.RemoteAddr = host, "127.0.0.1:12345"
		r.Header.Set("X-Forwarded-For", remote)
		r.Header.Set("Tailscale-User-Login", "viewer@example.org")
		r.Header.Set("X-Forwarded-Host", "bad.invalid")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("got HTTP %d, want %d", w.Code, want)
		}
	}
	const remote = "100.64.3.4"
	check(remote, authority, 204)
	for _, mutate := range []func(*http.Request){
		func(r *http.Request) { r.URL.Path = "/app" },
		func(r *http.Request) { r.Header.Set("Tailscale-Funnel-Request", "?1") },
		func(r *http.Request) { r.Header.Add("X-Forwarded-For", "100.65.0.2") },
		func(r *http.Request) { r.Header.Set("Tailscale-User-Login", "forged@example.org") },
		func(r *http.Request) { r.Header.Del("Tailscale-User-Login") },
	} {
		r := httptest.NewRequest("GET", "/private/app?x=1", nil)
		r.Host = authority
		r.Header.Set("X-Forwarded-For", remote)
		r.Header.Set("Tailscale-User-Login", "viewer@example.org")
		mutate(r)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != 403 {
			t.Fatal("expected denial", w.Code)
		}
	}
	if plainHTTP {
		check(remote, id.host, 403)
		check(remote, id.host+":443", 403)
	} else {
		check(remote, id.host+":443", 204)
		check(remote, id.host+":8080", 403)
	}
	check("127.0.0.1:56789", authority, 403)
	check(remote, "other.invalid", 403)
	p.UserProfile.LoginName = "viewer@other.example.org"
	check(remote, authority, 403)
	p.UserProfile.LoginName = "viewer@example.org"
	p.Node.Tags = []string{"tag:service"}
	check(remote, authority, 403)
	p.Node.Tags = nil
	p.Node.Sharer = 4
	check(remote, authority, 403)
	p.Node.Sharer = 0
	p.Node.Hostinfo = (&tailcfg.Hostinfo{ShareeNode: true}).View()
	check(remote, authority, 403)
	p.Node.Hostinfo = tailcfg.HostinfoView{}
	p.Node.Expired = true
	check(remote, authority, 403)
	p.Node.Expired = false
	st.CurrentTailnet.StableID = "changed"
	check(remote, authority, 403)
	st.CurrentTailnet.StableID = "org"
	st.Self.ID = "other-device"
	check(remote, authority, 403)
}

func TestShareForeground(t *testing.T) {
	for _, scenario := range []string{"cancel", "cancel HTTP", "other serve", "other foreground", "funnel", "missing ETag", "conflict", "switch"} {
		t.Run(scenario, func(t *testing.T) {
			lc, st, _, addr := shareFixture(t)
			plainHTTP := scenario == "cancel HTTP"
			if plainHTTP {
				st.CertDomains = nil
			}
			base := lc.Transport
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			reader, writer := io.Pipe()
			defer writer.Close()
			defer reader.Close()
			var posted int
			lc.Transport = shareTransport(func(r *http.Request) (*http.Response, error) {
				if r.URL.Path == "/localapi/v0/watch-ipn-bus" {
					state := ipn.Running
					b, _ := json.Marshal(ipn.Notify{State: &state, SessionID: "session"})
					body := io.MultiReader(bytes.NewReader(b), reader)
					return &http.Response{StatusCode: 200, Body: struct {
						io.Reader
						io.Closer
					}{body, reader}}, nil
				}
				if r.URL.Path != "/localapi/v0/serve-config" {
					return base.RoundTrip(r)
				}
				w := httptest.NewRecorder()
				if r.Method == "GET" {
					if scenario != "missing ETag" {
						w.Header().Set("ETag", "original")
					}
					sc := new(ipn.ServeConfig)
					switch scenario {
					case "other serve":
						sc.SetTCPForwarding(8080, "127.0.0.1:3000", false, 0, "")
					case "other foreground":
						sc.Foreground = map[string]*ipn.ServeConfig{"other": {}}
					case "funnel":
						sc.SetFunnel("other", 443, true)
					}
					json.NewEncoder(w).Encode(sc)
					return w.Result(), nil
				}
				posted++
				var sc ipn.ServeConfig
				if r.Header.Get("If-Match") != "original" || json.NewDecoder(r.Body).Decode(&sc) != nil || sc.IsFunnelOn() || len(sc.TCP) != 0 ||
					len(sc.Foreground) != 1 || sc.Foreground["session"] == nil {
					t.Fatal("expected only conditional foreground config")
				}
				port, host := uint16(443), ipn.HostPort("laptop.private.ts.net:443")
				if plainHTTP {
					port, host = 8080, "laptop.private.ts.net:8080"
				}
				fg := sc.Foreground["session"]
				h := fg.TCP[port]
				if len(fg.TCP) != 1 || h == nil || h.HTTPS == plainHTTP || h.HTTP != plainHTTP || h.TCPForward != "" ||
					len(fg.Web) != 1 || !strings.HasPrefix(fg.Web[host].Handlers["/"].Proxy, "http://127.0.0.1:") || fg.IsFunnelOn() {
					t.Fatal("unexpected forwarding target")
				}
				switch scenario {
				case "conflict":
					w.WriteHeader(412)
				case "switch":
					st.CurrentTailnet.StableID = "other"
				case "cancel", "cancel HTTP":
					time.AfterFunc(50*time.Millisecond, cancel)
				}
				return w.Result(), nil
			})
			id, err := shareNetwork(ctx, lc, addr, plainHTTP)
			if err != nil {
				t.Fatal(err)
			}
			err = id.serve(ctx, lc, addr, "/unused", "3000")
			if scenario == "cancel" || plainHTTP {
				if !errors.Is(err, context.Canceled) {
					t.Fatalf("cancel: %v", err)
				}
			} else if err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("expected refusal, got %v", err)
			}
			want := 0
			if scenario == "conflict" || scenario == "cancel" || plainHTTP || scenario == "switch" {
				want = 1
			}
			if posted != want {
				t.Fatalf("wrote Serve settings %d times, want %d", posted, want)
			}
			if _, err := writer.Write([]byte("x")); !errors.Is(err, io.ErrClosedPipe) {
				t.Fatal("watch still open")
			}
		})
	}
}
