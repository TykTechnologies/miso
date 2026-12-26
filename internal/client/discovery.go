package client

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/term"
	"tailscale.com/client/local"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/types/views"
	"tailscale.com/util/dnsname"
)

const controllerTag = "tag:miso-controller"
const discoveryFile = "discovery.json"

type discovery struct {
	TailnetID  string `json:"tailnet_id"`
	Tailnet    string `json:"tailnet"`
	Login      string `json:"login"`
	Controller string `json:"controller"`
	NodeID     string `json:"node_id"`
	Address    string `json:"address"`
	Tagged     bool   `json:"tagged"`
	SHA256     string `json:"sha256"`
}

type discoveryClient interface {
	Status(context.Context) (*ipnstate.Status, error)
	DialTCP(context.Context, string, uint16) (net.Conn, error)
}

func chooseController(st *ipnstate.Status, expected string) (discovery, error) {
	var d discovery
	if st == nil || st.BackendState != "Running" || !st.HaveNodeKey || st.CurrentTailnet == nil || st.CurrentTailnet.StableID == "" || st.Self == nil || st.Self.ID == "" || !st.Self.Online || st.Self.Expired || st.Self.IsTagged() {
		return d, errors.New("connect a user-owned Mac to the company tailnet")
	}
	tn := st.CurrentTailnet
	u := st.User[st.Self.UserID]
	if st.Self.UserID == 0 || u.ID != st.Self.UserID || !shareLogin.MatchString(u.LoginName) {
		return d, errors.New("cannot verify the signed-in Tailscale user")
	}
	if expected != "" && string(tn.StableID) != expected {
		return d, errors.New("connected to a different tailnet than --tailnet")
	}
	var tagged, named []*ipnstate.PeerStatus
	for _, p := range st.Peer {
		if p == nil || !p.InNetworkMap {
			continue
		}
		if p.IsTagged() {
			if views.SliceContains(*p.Tags, controllerTag) {
				tagged = append(tagged, p)
			}
		} else if tn.MagicDNSEnabled && tn.MagicDNSSuffix != "" && p.DNSName == "miso-team."+tn.MagicDNSSuffix+"." {
			named = append(named, p)
		}
	}
	peers := tagged
	if len(peers) == 0 && expected == "" {
		peers = named
	}
	if len(peers) == 0 {
		return d, errors.New("no eligible Miso controller found. Check company Tailscale access and tag:miso-controller or use a managed installer")
	}
	if len(peers) != 1 {
		return d, errors.New("multiple Miso controllers visible. Ask your operator for a managed pin")
	}
	p := peers[0]
	if !p.Online || p.ID == "" || p.ID == st.Self.ID || p.Expired || (p.KeyExpiry != nil && !p.KeyExpiry.IsZero() && !time.Now().Before(*p.KeyExpiry)) || p.ShareeNode || p.AltSharerUserID != 0 {
		return d, errors.New("Miso controller must be online, current and local to the tailnet")
	}
	host, suffix, ok := strings.Cut(strings.TrimSuffix(p.DNSName, "."), ".")
	if !ok || dnsname.ValidLabel(host) != nil || suffix == "" || suffix != tn.MagicDNSSuffix {
		return d, errors.New("controller is outside the active tailnet namespace")
	}
	for _, a := range p.TailscaleIPs {
		if !a.Is4() {
			continue
		}
		addr := netip.AddrPortFrom(a, 443).String()
		if _, err := controllerAddress(addr); err != nil || d.Address != "" {
			return discovery{}, errors.New("expected exactly one Tailscale controller IPv4 address")
		}
		d.Address = addr
	}
	if d.Address == "" {
		return d, errors.New("no Tailscale controller IPv4 address")
	}
	d.TailnetID = string(tn.StableID)
	d.Tailnet = tn.Name
	d.Login = u.LoginName
	d.NodeID = string(p.ID)
	d.Controller = host
	d.Tagged = len(tagged) == 1
	return d, nil
}

func discover(ctx context.Context, lc discoveryClient, expected string) (discovery, Config, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	snapshot := func() (discovery, error) {
		st, err := lc.Status(ctx)
		if err != nil {
			return discovery{}, errors.New("cannot read local Tailscale status")
		}
		return chooseController(st, expected)
	}
	d, err := snapshot()
	if err != nil {
		return discovery{}, Config{}, err
	}
	addr, _ := controllerAddress(d.Address)
	conn, err := lc.DialTCP(ctx, addr.Addr().String(), 8443)
	if err != nil {
		return discovery{}, Config{}, fmt.Errorf("cannot reach the controller over Tailscale on port 8443: %w", err)
	}
	defer conn.Close()
	c, err := inspectController(ctx, conn, d.Address)
	if err != nil {
		return discovery{}, Config{}, err
	}
	after, err := snapshot()
	if err != nil || after != d {
		return discovery{}, Config{}, errors.New("Tailscale identity changed during discovery")
	}
	d.SHA256 = controllerFingerprint(c.ServerCA)
	return d, c, nil
}

// The caller has already verified the public front certificate.
func controllerFingerprint(front string) string {
	leaf, _ := pem.Decode([]byte(front))
	return fmt.Sprintf("%x", sha256.Sum256(leaf.Bytes))
}

// This handshake collects a candidate only. Send no device identity, request
// or application data. The normal mTLS enrollment independently pins the leaf.
func inspectController(ctx context.Context, conn net.Conn, addr string) (Config, error) {
	var c Config
	t := tls.Client(conn, &tls.Config{MinVersion: tls.VersionTLS13, ServerName: serverName,
		InsecureSkipVerify: true, // Self-signed leaf checked below, no ambient roots.
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) != 1 {
				return errors.New("expected one controller certificate")
			}
			peer := cs.PeerCertificates[0]
			pin := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peer.Raw}))
			if err := verifyControllerPin(pin); err != nil {
				return err
			}
			roots := x509.NewCertPool()
			roots.AddCert(peer)
			if _, err := peer.Verify(x509.VerifyOptions{DNSName: serverName, Roots: roots}); err != nil {
				return err
			}
			c = Config{Address: addr, ServerCA: pin}
			return nil
		}})
	if err := t.HandshakeContext(ctx); err != nil {
		return Config{}, fmt.Errorf("controller certificate check: %w", err)
	}
	return c, nil
}

func (d discovery) confirm(in io.Reader, out io.Writer) error {
	fmt.Fprintf(out, "Tailnet %q (%q)  User %q\nController %q (%s)  Node %q\nSHA-256 %s\n", d.Tailnet, d.TailnetID, d.Login, d.Controller, d.Address, d.NodeID, d.SHA256)
	expected := d.SHA256
	if d.Tagged {
		expected = "yes"
		fmt.Fprint(out, "Verify this tagged controller with your operator. Trust it and request a billable VM? [yes/no] ")
	} else {
		fmt.Fprint(out, "Untagged controller. Paste the SHA-256 fingerprint supplied independently by your operator to trust it and request a billable VM: ")
	}
	return confirmAnswer(in, expected)
}

func confirmAnswer(in io.Reader, expected string) error {
	line, err := bufio.NewReader(io.LimitReader(in, 128)).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != expected {
		return errors.New("controller trust declined")
	}
	return nil
}

func (d discovery) remember(dir string, approve func() error) error {
	if err := os.Mkdir(dir, 0700); err != nil && !os.IsExist(err) {
		return err
	}
	lock, err := enrollmentLock(dir)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := unassigned(dir); err != nil {
		return err
	}
	path := filepath.Join(dir, discoveryFile)
	if err := securePath(path, false); err == nil {
		raw, err := os.ReadFile(path)
		var previous discovery
		if err != nil || json.Unmarshal(raw, &previous) != nil {
			return errors.New("cannot read the saved discovery pin")
		}
		// Adding an admin tag can strengthen an existing fingerprint pin.
		// A tag loss or any other identity change still stops a retry.
		if d.Tagged {
			previous.Tagged = true
		}
		if d != previous {
			return errors.New("controller, certificate or Tailscale identity changed since enrollment began. Verify with your operator")
		}
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	if err := approve(); err != nil {
		return err
	}
	return writePrivateJSON(path, d, os.Link)
}

func enrollmentConfig(ctx context.Context, dir, bundled string, op operation) (Config, error) {
	c, err := managedEnrollment(bundled)
	if !errors.Is(err, errNoManagedEnrollment) || op.mode == "managed" {
		if err == nil && op.mode == "tailnet" {
			return Config{}, errors.New("managed enrollment is configured. Omit --trust=tailnet")
		}
		if err == nil && op.action == "open" {
			fmt.Fprintf(os.Stderr, "Managed controller %s. Request and open a billable VM? [yes/no] ", c.Address)
			if err := confirmAnswer(os.Stdin, "yes"); err != nil {
				return Config{}, err
			}
		}
		return c, err
	}
	return discoveredEnrollment(ctx, dir, new(local.Client), op)
}

func discoveredEnrollment(ctx context.Context, dir string, lc discoveryClient, op operation) (Config, error) {
	expected := ""
	if op.mode == "tailnet" {
		expected = op.args[0]
	}
	d, c, err := discover(ctx, lc, expected)
	if err != nil {
		return Config{}, err
	}
	err = d.remember(dir, func() error {
		if expected != "" && d.Tagged && d.TailnetID == expected {
			return nil
		}
		if !term.IsTerminal(int(os.Stdin.Fd())) || !term.IsTerminal(int(os.Stderr.Fd())) {
			return errors.New("first use needs an interactive terminal, a managed pin or --trust=tailnet with an approved --tailnet=ID")
		}
		return d.confirm(os.Stdin, os.Stderr)
	})
	if err != nil {
		return Config{}, err
	}
	return c, nil
}

func showDiscovery(ctx context.Context, w io.Writer) error {
	d, _, err := discover(ctx, new(local.Client), "")
	if err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(d)
}
