package client

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"syscall"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/tailcfg"
	"tailscale.com/util/dnsname"
)

var (
	errShareNetwork = errors.New("connect to the company Tailscale account with your enrolled controller online")
	shareLogin      = regexp.MustCompile(`^[a-zA-Z0-9._+-]+@([a-zA-Z0-9.-]+)$`)
)

// Pin the account and the actual devices, not just a DNS suffix or a
// 100.x address that another network could reuse.
type shareIdentity struct {
	tailnet             tailcfg.StableTailnetID
	node, controller    tailcfg.StableNodeID
	user                tailcfg.UserID
	login, domain, host string
	plainHTTP           bool
}

func (id shareIdentity) endpoint() (scheme, authority string) {
	if id.plainHTTP {
		return "http", id.host + ":8080"
	}
	return "https", id.host
}

func shareOwner(st *ipnstate.Status, plainHTTP bool) (shareIdentity, error) {
	if st == nil || st.BackendState != "Running" || !st.HaveNodeKey || st.CurrentTailnet == nil || st.CurrentTailnet.StableID == "" {
		return shareIdentity{}, errShareNetwork
	}
	self := st.Self
	if self == nil || !self.Online || self.Expired || self.ID == "" || self.UserID == 0 || self.Tags != nil && self.Tags.Len() > 0 {
		return shareIdentity{}, errShareNetwork
	}
	u := st.User[self.UserID]
	m := shareLogin.FindStringSubmatch(u.LoginName)
	if u.ID != self.UserID || m == nil {
		return shareIdentity{}, errShareNetwork
	}
	host := strings.TrimSuffix(self.DNSName, ".")
	label, suffix, ok := strings.Cut(host, ".")
	if !st.CurrentTailnet.MagicDNSEnabled || !ok || dnsname.ValidLabel(label) != nil || suffix == "" ||
		suffix != st.CurrentTailnet.MagicDNSSuffix {
		return shareIdentity{}, errors.New("sharing requires MagicDNS on this Mac")
	}
	if !plainHTTP && !slices.Contains(st.CertDomains, host) {
		return shareIdentity{}, errors.New("Tailscale HTTPS is unavailable on this Mac. Use --http to explicitly share over Tailscale without browser TLS")
	}
	for part := range strings.SplitSeq(suffix, ".") {
		if dnsname.ValidLabel(part) != nil {
			return shareIdentity{}, errShareNetwork
		}
	}
	return shareIdentity{tailnet: st.CurrentTailnet.StableID, node: self.ID, user: self.UserID,
		login: u.LoginName, domain: m[1], host: host, plainHTTP: plainHTTP}, nil
}

func shareNetwork(ctx context.Context, lc *local.Client, addr netip.Addr, plainHTTP bool) (shareIdentity, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := lc.Status(ctx)
	if err != nil {
		return shareIdentity{}, errShareNetwork
	}
	id, err := shareOwner(st, plainHTTP)
	if err != nil {
		return shareIdentity{}, err
	}
	for _, p := range st.Peer {
		if p != nil && p.InNetworkMap && p.Online && !p.Expired && !p.ShareeNode && p.AltSharerUserID == 0 &&
			p.ID != "" && slices.Contains(p.TailscaleIPs, addr) && strings.HasSuffix(p.DNSName, "."+st.CurrentTailnet.MagicDNSSuffix+".") {
			id.controller = p.ID
			return id, nil
		}
	}
	return shareIdentity{}, errShareNetwork
}

// Use Serve's HTTP proxy. It overwrites the client identity and address.
// Require the same identity from the current network map on every request.
func (id shareIdentity) authorize(ctx context.Context, lc *local.Client, r *http.Request) bool {
	remote, err := netip.ParseAddr(r.Header.Get("X-Forwarded-For"))
	if err != nil || len(r.Header.Values("X-Forwarded-For")) != 1 || len(r.Header.Values("Tailscale-User-Login")) != 1 || r.Header.Get("Tailscale-Funnel-Request") != "" {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	p, err := lc.WhoIsProto(ctx, "tcp", remote.String())
	if err != nil || p == nil || p.Node == nil || p.UserProfile == nil {
		return false
	}
	n, u := p.Node, p.UserProfile
	m := shareLogin.FindStringSubmatch(u.LoginName)
	if n.IsTagged() || n.Hostinfo.Valid() && n.Hostinfo.ShareeNode() || n.IsJailed || n.IsWireGuardOnly || n.UnsignedPeerAPIOnly || n.Sharer != 0 || n.Expired ||
		!time.Now().Before(n.KeyExpiry) || n.StableID == "" || n.User == 0 || n.User != u.ID ||
		m == nil || r.Header.Get("Tailscale-User-Login") != u.LoginName || !strings.EqualFold(m[1], id.domain) {
		return false
	}
	st, err := lc.StatusWithoutPeers(ctx)
	if err != nil {
		return false
	}
	owner, err := shareOwner(st, id.plainHTTP)
	id.controller = ""
	return err == nil && owner == id
}

func (id shareIdentity) handler(lc *local.Client, socket, port, prefix string) http.Handler {
	scheme, authority := id.endpoint()
	target := &url.URL{Scheme: "http", Host: "127.0.0.1:" + port}
	proxy := &httputil.ReverseProxy{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", socket)
			},
			IdleConnTimeout: 30 * time.Second,
		},
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(target)
			for k := range r.Out.Header {
				if strings.HasPrefix(strings.ToLower(strings.ReplaceAll(k, "_", "-")), "tailscale-") {
					r.Out.Header.Del(k)
				}
			}
			r.Out.Header.Set("X-Forwarded-Proto", scheme)
			r.Out.Header.Set("X-Forwarded-Host", authority)
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, _ error) {
			http.Error(w, "VM HTTP preview unavailable", http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		validHost := r.Host == authority || !id.plainHTTP && r.Host == id.host+":443"
		if !validHost || r.Method == http.MethodConnect || r.URL.IsAbs() ||
			!strings.HasPrefix(r.URL.Path, prefix+"/") || !id.authorize(r.Context(), lc, r) {
			http.Error(w, "private preview", http.StatusForbidden)
			return
		}
		http.StripPrefix(prefix, proxy).ServeHTTP(w, r)
	})
}

func shareArgs(c Config, dir, socket, port string) []string {
	return []string{"-F", profilePath(c, dir), "-NT", "-o", "ExitOnForwardFailure=yes",
		"-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
		"-L", socket + ":127.0.0.1:" + port, c.Alias()}
}

// OpenSSH creates the socket after authentication and host-key verification.
func waitShareSSH(ctx context.Context, socket string) error {
	tick := time.NewTicker(50 * time.Millisecond)
	defer tick.Stop()
	timeout := time.NewTimer(45 * time.Second)
	defer timeout.Stop()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-timeout.C:
			return errors.New("timed out establishing SSH forwarding")
		case <-tick.C:
			if st, err := os.Lstat(socket); err == nil && st.Mode()&os.ModeSocket != 0 {
				return nil
			}
		}
	}
}

func share(ctx context.Context, c Config, dir, exe, port string, plainHTTP bool) error {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	for _, path := range []string{profilePath(c, dir), filepath.Join(dir, c.Alias()+".known_hosts")} {
		if err := securePath(path, false); err != nil {
			return errors.New("missing or unsafe SSH profile, run miso login")
		}
	}
	if err := profile(c, dir, exe); err != nil {
		return err
	}
	addr, err := controllerAddress(c.Address)
	if err != nil {
		return err
	}
	lc := new(local.Client)
	id, err := shareNetwork(ctx, lc, addr.Addr(), plainHTTP)
	if err != nil {
		return err
	}
	// Keep the socket path short enough for macOS and out of SSH config.
	tmp, err := os.MkdirTemp("/tmp", "miso-share-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	socket := filepath.Join(tmp, "ssh")
	run, cancel := context.WithCancelCause(ctx)
	cmd := exec.CommandContext(run, "/usr/bin/ssh", shareArgs(c, dir, socket, port)...)
	cmd.Env = append(os.Environ(), "MISO_SSH_NO_WAKE=1")
	cmd.Stderr = os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		cancel(err)
		return err
	}
	done := make(chan struct{})
	go func() {
		cmd.Wait()
		cancel(errors.New("SSH forwarding stopped. Check the VM with miso status and use miso open --wait if asleep"))
		close(done)
	}()
	defer func() { cancel(nil); <-done }()
	err = waitShareSSH(run, socket)
	if err == nil {
		err = id.serve(run, lc, addr.Addr(), socket, port)
	}
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// Use the foreground WatchIPNBus session, just like tailscale serve without
// --bg. Closing the watch removes only our forward, even on abrupt exit.
func (id shareIdentity) serve(ctx context.Context, lc *local.Client, addr netip.Addr, socket, port string) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	// The watch context must outlive setup. Bound the initial handshake
	// separately in case the local daemon is unresponsive.
	timer := time.AfterFunc(10*time.Second, func() { cancel(errShareNetwork) })
	defer timer.Stop()
	watch, err := lc.WatchIPNBus(ctx, ipn.NotifyInitialState)
	if err != nil {
		return errors.New("cannot start a foreground Tailscale Serve session")
	}
	defer watch.Close()
	n, err := watch.Next()
	if !timer.Stop() || err != nil || n.ErrMessage != nil || n.SessionID == "" || n.State == nil || *n.State != ipn.Running {
		return errShareNetwork
	}
	go func() {
		for {
			n, err := watch.Next()
			if err != nil || n.ErrMessage != nil || n.State != nil && *n.State != ipn.Running ||
				n.SelfChange != nil && (n.SelfChange.StableID != id.node || n.SelfChange.User != id.user || n.SelfChange.Expired) {
				cancel(errShareNetwork)
				return
			}
		}
	}()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer listener.Close()
	setup, finish := context.WithTimeout(ctx, 10*time.Second)
	defer finish()
	sc, err := lc.GetServeConfig(setup)
	if err != nil || sc == nil || sc.ETag == "" {
		return errors.New("cannot safely read the current Tailscale Serve configuration")
	}
	if len(sc.TCP)+len(sc.Web)+len(sc.Services)+len(sc.AllowFunnel)+len(sc.Foreground) != 0 {
		return errors.New("this Mac already has a Serve or Funnel configuration, leaving it unchanged")
	}
	if actual, err := shareNetwork(setup, lc, addr, id.plainHTTP); err != nil || actual != id {
		return errShareNetwork
	}
	fg := new(ipn.ServeConfig)
	// Route only the daemon's requests to this process. The random path
	// is private to the local hop and is stripped before forwarding.
	prefix := "/" + rand.Text()
	backend := &ipn.HTTPHandler{Proxy: "http://" + listener.Addr().String() + prefix + "/"}
	publicPort := uint16(443)
	if id.plainHTTP {
		publicPort = 8080
	}
	fg.SetWebHandler(backend, id.host, publicPort, "/", !id.plainHTTP, "")
	sc.Foreground = map[string]*ipn.ServeConfig{n.SessionID: fg}
	// The daemon checks the ETag atomically. Never retry a conflicting write.
	if err := lc.SetServeConfig(setup, sc); err != nil {
		return errors.New("cannot start Tailscale Serve. Check Serve permissions and concurrent configuration changes")
	}
	if actual, err := shareNetwork(setup, lc, addr, id.plainHTTP); err != nil || actual != id {
		return errShareNetwork
	}
	srv := &http.Server{
		Handler:           id.handler(lc, socket, port, prefix),
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 90 * time.Second, // First connection may provision a certificate.
		IdleTimeout:       time.Minute,
	}
	defer srv.Close()
	go func() { cancel(srv.Serve(listener)) }()
	fmt.Fprintf(os.Stderr, "Sharing VM port %s with @%s users allowed by Tailscale. Press Ctrl+C to stop.\n", port, id.domain)
	scheme, authority := id.endpoint()
	fmt.Println(scheme + "://" + authority + "/")
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return context.Cause(ctx)
		case <-tick.C:
			if actual, err := shareNetwork(ctx, lc, addr, id.plainHTTP); err != nil || actual != id {
				return errShareNetwork
			}
		}
	}
}
