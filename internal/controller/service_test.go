package controller

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/TykTechnologies/miso/internal/deployment"
	"github.com/TykTechnologies/miso/internal/guest"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"tailscale.com/client/tailscale/apitype"
	"tailscale.com/tailcfg"
)

type cloud struct {
	power      string
	starts     int
	stateCalls int
}

func (c *cloud) State(context.Context, Seat) (string, error) { c.stateCalls++; return c.power, nil }
func (c *cloud) Start(context.Context, Seat) error           { c.starts++; return nil }

func fixture(t *testing.T) (*Service, *machine, *cloud, *tls.ConnectionState, *apitype.WhoIsResponse) {
	t.Helper()
	tlsState := &tls.ConnectionState{Version: tls.VersionTLS13, PeerCertificates: []*x509.Certificate{{Raw: []byte("one"), NotAfter: time.Now().Add(time.Hour)}}}
	seat := Seat{Slot: "p1", Generation: "g1", Owner: "owner1", Instance: "i-00000000000000001", IP: deployment.PrimaryNetwork + ".132", Size: "standard", Login: "test@" + deployment.Domain, Node: "node1", UserID: 3, DeviceSHA256: certificateID(tlsState)}
	peer := &apitype.WhoIsResponse{Node: &tailcfg.Node{User: 3, MachineAuthorized: true, KeyExpiry: time.Now().Add(time.Hour), StableID: "node1", Addresses: []netip.Prefix{netip.MustParsePrefix("100.70.0.1/32")}}, UserProfile: &tailcfg.UserProfile{ID: 3, LoginName: seat.Login}}
	c := &cloud{power: "running"}
	s, err := New(Config{Tailnet: "T", ControllerIP: primaryIP, Seats: []Seat{seat}}, c, func(context.Context, string) (*apitype.WhoIsResponse, error) { return peer, nil }, tls.Certificate{}, nil, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	m := s.fleet[seat.DeviceSHA256]
	// These tests model steady-state operation after startup grace.
	m.transition = transition{idle: 1800, grace: 300}
	m.call = func(ctx context.Context, path string, payload any) (guest.Status, error) {
		return guest.Status{Generation: "g1", State: "ready", Nonce: "never-expose"}, nil
	}
	return s, m, c, tlsState, peer
}
func post(s *Service, conn *tls.ConnectionState, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "https://test/v1/me/"+path, strings.NewReader(body))
	r.RemoteAddr = "100.70.0.1:3131"
	r.TLS = conn
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

const current = `{"generation":"g1"}`

func TestAuthorizationBeforeRouting(t *testing.T) {
	for _, scenario := range []string{"valid", "unknown", "no-cert", "expired", "wrong-account", "wrong-login", "other-device", "node-expired", "untagged-required", "shared", "wrong-ip", "jailed", "wireguard", "unsigned", "expired-peer", "peer-omits-self-flag", "whois-failure"} {
		t.Run(scenario, func(t *testing.T) {
			s, _, c, conn, p := fixture(t)
			want := 403
			switch scenario {
			case "valid":
				want = 200
			case "unknown":
				conn.PeerCertificates[0].Raw = []byte("foreign")
			case "no-cert":
				conn = nil
			case "expired":
				conn.PeerCertificates[0].NotAfter = time.Now().Add(-time.Second)
			case "wrong-account":
				p.UserProfile.ID++
				p.Node.User++
			case "wrong-login":
				p.UserProfile.LoginName = "test@personal.invalid"
			case "other-device":
				p.Node.StableID = "node2"
			case "node-expired":
				p.Node.KeyExpiry = time.Now().Add(-time.Hour)
			case "untagged-required":
				p.Node.Tags = []string{"tag:server"}
			case "shared":
				p.Node.Sharer = 7
			case "wrong-ip":
				p.Node.Addresses = nil
			case "jailed":
				p.Node.IsJailed = true
			case "wireguard":
				p.Node.IsWireGuardOnly = true
			case "unsigned":
				p.Node.UnsignedPeerAPIOnly = true
			case "expired-peer":
				p.Node.Expired = true
			case "peer-omits-self-flag":
				want = 200
				p.Node.MachineAuthorized = false
			case "whois-failure":
				s.who = func(context.Context, string) (*apitype.WhoIsResponse, error) { return nil, errors.New("offline") }
			}
			for _, op := range []string{"open", "status", "create"} {
				w := post(s, conn, op, current)
				if w.Code != want || strings.Contains(w.Body.String(), "never-expose") {
					t.Fatalf("%s %v", op, w)
				}
			}
			if want != 200 && c.stateCalls != 0 {
				t.Fatal("cloud reached")
			}
		})
	}
}
func TestNoUserTarget(t *testing.T) {
	s, _, c, conn, _ := fixture(t)
	for _, body := range []string{`{"generation":"old"}`, `{"generation":"g1","instance":"other"}`, current + current, `{"generation":"g1","slot":"owner2"}`} {
		for _, op := range []string{"open", "sleep", "resize", "create", "status"} {
			if post(s, conn, op, body).Code < 400 {
				t.Error(op, body)
			}
		}
	}
	for _, op := range []string{"delete", "retire", "check", "open?target=guest", "ssh", "terminate"} {
		if post(s, conn, op, current).Code != 404 {
			t.Error(op)
		}
	}
	if c.stateCalls > 0 {
		t.Fatal("invalid input reached AWS")
	}
}
func TestConcurrentWakeAndRequests(t *testing.T) {
	s, m, c, conn, _ := fixture(t)
	c.power = "stopped"
	for _, op := range []string{"status", "sleep", "hold", "create"} {
		post(s, conn, op, current)
	}
	if c.starts != 0 {
		t.Fatal("implicit wake")
	}
	var wg sync.WaitGroup
	for i := 0; i < 30; i++ {
		wg.Go(func() {
			if post(s, conn, "open", current).Code != 200 {
				t.Error("open")
			}
		})
	}
	wg.Wait()
	if c.starts != 1 {
		t.Fatal(c.starts)
	}
	if post(s, conn, "resize", `{"generation":"g1","size":"large"}`).Code != 200 {
		t.Fatal("resize")
	}
	if change := m.pendingResize(s.dir); change.RequestedSize != "large" {
		t.Fatal("resize request missing after concurrent opens")
	}
}
func TestUncertaintyAndAttachBlockSleep(t *testing.T) {
	s, m, c, _, _ := fixture(t)
	count := 0
	var st guest.Status
	var failure error
	m.call = func(ctx context.Context, path string, v any) (guest.Status, error) {
		if path == "sleep" {
			count++
		}
		return st, failure
	}
	do := func() { _, _ = s.act(t.Context(), m, "check", request{}) }
	st = guest.Status{Auto: true, Reason: "eligible", Memory: 10, Nonce: "abc", State: "ready"}
	failure = errors.New("interrupted")
	do()
	failure = nil
	m.admitted.Add(1)
	do()
	m.admitted.Add(-1)
	st.Auto = false
	do()
	st.Auto = true
	st.Reason = "ssh"
	do()
	st.Reason = "eligible"
	c.power = "stopping"
	do()
	if count != 0 || c.starts != 0 {
		t.Fatal(count)
	}
	c.power = "running"
	// A queued proxy request has not acquired the seat or been admitted.
	m.tunnels <- struct{}{}
	do()
	<-m.tunnels
	if count != 1 {
		t.Fatal(count)
	}
}
func TestInstancePins(t *testing.T) {
	_, m, _, _, _ := fixture(t)
	i := types.Instance{NetworkInterfaces: []types.InstanceNetworkInterface{{PrivateIpAddresses: []types.InstancePrivateIpAddress{{}}}}, InstanceId: &m.Instance, PrivateIpAddress: &m.IP, InstanceType: types.InstanceType(sizes[m.Size]), MetadataOptions: &types.InstanceMetadataOptionsResponse{HttpTokens: types.HttpTokensStateRequired}, HibernationOptions: &types.HibernationOptions{Configured: aws.Bool(true)}}
	for k, v := range map[string]string{deployment.TagPrefix + "Workstation": "managed", deployment.TagPrefix + "Slot": m.Slot, deployment.TagPrefix + "Generation": m.Generation, deployment.TagPrefix + "Owner": m.Owner} {
		i.Tags = append(i.Tags, types.Tag{Key: &k, Value: &v})
	}
	if !matches(i, m.Seat) {
		t.Fatal("expected match")
	}
	for j := range i.Tags {
		v := i.Tags[j].Value
		i.Tags[j].Value = aws.String("other")
		if matches(i, m.Seat) {
			t.Fatal("unexpected tag")
		}
		i.Tags[j].Value = v
	}
	i.PublicIpAddress = aws.String("192.0.2.1")
	if matches(i, m.Seat) {
		t.Fatal("unexpected public ip")
	}
}

func TestResizeWithdrawal(t *testing.T) {
	s, m, _, conn, _ := fixture(t)
	path := s.dir + "/" + m.Slot + "-" + m.Generation + ".request"
	for _, size := range []string{"large", "memory", m.Size, m.Size} {
		resp := post(s, conn, "resize", "{\"generation\":\"g1\",\"size\":\""+size+"\"}")
		if resp.Code != 200 {
			t.Fatalf("resize to %s returned %d", size, resp.Code)
		}
		b, err := os.ReadFile(path)
		if size == m.Size {
			if !errors.Is(err, os.ErrNotExist) || !strings.Contains(resp.Body.String(), "current size") {
				t.Fatalf("stale request on withdrawal: %q (%v)", b, err)
			}
		} else if err != nil || m.pendingResize(s.dir).RequestedSize != size {
			t.Fatalf("incorrect request %q (%v)", b, err)
		}
	}
}

func TestPressureDefersSleepForExistingImages(t *testing.T) {
	s, m, _, _, _ := fixture(t)
	for _, reason := range []string{"idle", "grace", "eligible"} {
		for _, mem := range []float64{0, 50, 79} {
			m.call = func(ctx context.Context, path string, _ any) (guest.Status, error) {
				if path != "status" {
					t.Fatalf("unexpected %s", path)
				}
				return guest.Status{State: "ready", Reason: reason, Memory: mem, Auto: true, Nonce: "legacy"}, nil
			}
			want := "memory_pressure"
			if mem == 0 {
				want = "memory_unknown"
			}
			for _, op := range []string{"check", "sleep", "status"} {
				r, err := s.act(t.Context(), m, op, request{})
				if r.Guest.Reason != want || r.Guest.Nonce != "" || (op == "sleep") != errors.Is(err, errBusy) {
					t.Fatal(op, r, err)
				}
			}
		}
	}
}

func TestFailedSSHDoesNotAttachOrWake(t *testing.T) {
	s, m, c, conn, _ := fixture(t)
	// An IPv6 literal cannot be reached by the fixed tcp4 dialer.
	m.IP = "::1"
	m.call = func(_ context.Context, path string, _ any) (guest.Status, error) {
		if path != "status" || c.power != "running" {
			t.Fatalf("unexpected %s on %s guest", path, c.power)
		}
		return guest.Status{State: "ready"}, nil
	}
	for _, power := range []string{"stopped", "pending", "stopping", "running", "running"} {
		c.power = power
		r := httptest.NewRequest("POST", "https://test/v1/me/ssh", strings.NewReader(current))
		r.RemoteAddr, r.TLS = "100.70.0.1:3131", conn
		r.Header.Set("Connection", "Upgrade")
		r.Header.Set("Upgrade", "ssh")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		want := 409
		if power == "running" {
			want = 503
		}
		if w.Code != want || c.starts != 0 || len(m.tunnels) != 0 || m.admitted.Load() != 0 {
			t.Fatalf("%s: HTTP %d, %d starts, %d reservations", power, w.Code, c.starts, len(m.tunnels))
		}
	}
}
