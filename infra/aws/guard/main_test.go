package guard

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
	"time"
)

func TestServiceList(t *testing.T) {
	b, err := os.ReadFile("services.txt")
	if err != nil {
		t.Fatal(err)
	}
	allow, err := parsePolicy(string(b))
	if err != nil {
		t.Fatal(err)
	}
	for _, allowed := range []string{"ec2.us-east-2.amazonaws.com", "secretsmanager.us-east-2.amazonaws.com", "api.github.com"} {
		if !allow[allowed] {
			t.Error("missing", allowed)
		}
	}
	for _, denied := range []string{"*.api.github.com", "169.254.169.254", "a.b\na.b", "localhost", "any.domain:443", "x..y", ""} {
		if _, err := parsePolicy(denied); err == nil {
			t.Error("accepted", denied)
		}
	}
	for _, target := range []string{"api.github.com:22", "user@api.github.com:443", "github.com.example:443", "127.0.0.1:443", "[::1]:443", "amazon.com:443", "controlplane.tailscale.com:443"} {
		req := httptest.NewRequest(http.MethodConnect, target, nil)
		rec := httptest.NewRecorder()
		allow.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Error(target, rec.Code)
		}
	}
}

func TestPublicAddresses(t *testing.T) {
	for _, s := range []string{"10.90.40.36", "169.254.169.254", "100.100.100.100", "127.0.0.1", "0.0.0.0", "172.31.255.255", "192.168.1.1", "::ffff:10.0.0.1", "fc00::", "255.255.255.255", "198.18.1.1", "203.0.113.11"} {
		if publicIPv4(netip.MustParseAddr(s)) {
			t.Error("accepted", s)
		}
	}
	if !publicIPv4(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("public address denied")
	}
}

func TestRequireMatchingHello(t *testing.T) {
	for _, pair := range [][2]string{{"api.github.com", "api.github.com"}, {"api.github.com", "github.com"}, {"api.github.com", "127.0.0.1"}} {
		c, s := net.Pipe()
		deadline := time.Now().Add(3 * time.Second)
		_ = c.SetDeadline(deadline)
		_ = s.SetDeadline(deadline)
		tc := tls.Client(c, &tls.Config{ServerName: pair[1], MinVersion: tls.VersionTLS12})
		end := make(chan struct{})
		go func() { _ = tc.Handshake(); close(end) }()
		var wire bytes.Buffer
		raw, err := hello(s, bufio.NewReader(io.TeeReader(s, &wire)), pair[0])
		_ = s.Close()
		_ = c.Close()
		<-end
		if pair[0] == pair[1] {
			if err != nil || len(raw) < 5 || !bytes.Equal(raw, wire.Bytes()) {
				t.Errorf("bad replay: %v", err)
			}
		} else if err == nil {
			t.Error("accepted wrong SNI")
		}
	}
}
