package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testCert(t *testing.T, usage x509.ExtKeyUsage, until time.Time) (tls.Certificate, string) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{SerialNumber: big.NewInt(int64(usage)), NotBefore: time.Now().Add(-time.Hour), NotAfter: until,
		IsCA: false, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature,
		DNSNames: []string{serverName}, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
func testClient(t *testing.T, handler http.HandlerFunc) *Client {
	t.Helper()
	c := sampleConfig(t)
	server, ca := testCert(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	device, pub := testCert(t, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	c.ServerCA = ca
	c.ClientCert = pub
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.TLS.Version != tls.VersionTLS13 || r.TLS.ServerName != serverName ||
			len(r.TLS.VerifiedChains) == 0 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, device.Certificate[0]) {
			t.Error("missing mTLS or invalid method")
			http.Error(w, "denied", 403)
			return
		}
		var req Request
		if json.NewDecoder(r.Body).Decode(&req) != nil || req.Generation != c.Generation {
			t.Error("missing generation")
			http.Error(w, "invalid", 400)
			return
		}
		handler(w, r)
	}))
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM([]byte(pub))
	srv.TLS = &tls.Config{ClientCAs: roots, ClientAuth: tls.RequireAndVerifyClientCert, Certificates: []tls.Certificate{server}, MinVersion: tls.VersionTLS13}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	t.Cleanup(srv.Close)
	c.Address = srv.Listener.Addr().String()
	conf, err := c.TLS(device.PrivateKey.(ed25519.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	return New(c, conf)
}
func TestTLS(t *testing.T) {
	c := sampleConfig(t)
	key, pub := testCert(t, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	c.ServerCA = pub
	c.ClientCert = pub
	_, other, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.TLS(other); err == nil {
		t.Error("accepted mismatched device")
	}
	key, c.ClientCert = testCert(t, x509.ExtKeyUsageClientAuth, time.Now().Add(-time.Minute))
	if _, err = c.TLS(key.PrivateKey.(ed25519.PrivateKey)); err == nil {
		t.Error("accepted expired device")
	}
	for _, mutate := range []func(*tls.Config){
		func(c *tls.Config) { c.ServerName = "wrong.internal" },
		func(c *tls.Config) { c.RootCAs = x509.NewCertPool() },
		func(c *tls.Config) { c.Certificates = nil },
	} {
		cli := testClient(t, func(w http.ResponseWriter, r *http.Request) { t.Error("reached controller") })
		conf := cli.tls.Clone()
		mutate(conf)
		if _, err := New(cli.cfg, conf).Do(context.Background(), "status", Request{}); err == nil {
			t.Error("bad TLS accepted")
		}
	}
}

const ready = "{\"power\":\"running\",\"guest\":{\"state\":\"ready\",\"generation\":\"v2\",\"nonce\":\"secret\"}}"

func TestExplicitOpen(t *testing.T) {
	var calls atomic.Int32
	cli := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/me/open" {
			t.Errorf("unexpected call %s", r.URL.Path)
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(202)
			fmt.Fprint(w, "{\"power\":\"pending\"}")
			return
		}
		fmt.Fprint(w, ready)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r, err := cli.Open(ctx)
	if err != nil || r.Power != "running" || r.Guest.Nonce != "" || calls.Load() != 2 {
		t.Fatal(err, r, calls.Load())
	}
}
func TestAPIRefusals(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		op     string
		status int
		body   string
		want   error
	}{
		{"ssh", 403, "", ErrUnauthorized}, {"sleep", 409, "{}", ErrBusy}, {"open", 403, "", ErrUnauthorized},
		{"status", 503, "", ErrUnavailable}, {"hold", 200, strings.Replace(ready, "v2", "v3", 1), ErrGeneration},
		{"open", 200, strings.Replace(ready, "v2", "", 1), ErrGeneration}, {"status", 307, "", nil},
		{"open", 409, "{\"guest\":{\"reason\":\"uncertain_stop\"}}", nil},
		{"status", 200, strings.Repeat(" ", 33000) + "{}", nil}, {"status", 200, "broken", nil},
	} {
		var calls atomic.Int32
		cli := testClient(t, func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			if r.URL.Path != "/v1/me/"+tc.op {
				t.Errorf("unexpected %s", r.URL.Path)
			}
			w.Header().Set("Location", "/unexpected")
			w.WriteHeader(tc.status)
			fmt.Fprint(w, tc.body)
		})
		var err error
		switch tc.op {
		case "ssh":
			err = cli.Proxy(ctx, strings.NewReader(""), io.Discard)
		case "open":
			short, cancel := context.WithTimeout(ctx, time.Second)
			_, err = cli.Open(short)
			cancel()
		default:
			_, err = cli.Do(ctx, tc.op, Request{Generation: "override"})
		}
		if calls.Load() != 1 || err == nil || errors.Is(err, context.DeadlineExceeded) || tc.want != nil && !errors.Is(err, tc.want) {
			t.Fatalf("%s status %d: %v calls=%d", tc.op, tc.status, err, calls.Load())
		}
	}
}
func TestProxy(t *testing.T) {
	const banner = "SSH-2.0-TEST\r\n"
	const data = "client-hello\x00"
	cli := testClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/me/ssh" || r.Header.Get("Connection") != "Upgrade" || r.Header.Get("Upgrade") != "ssh" {
			t.Error("bad upgrade")
			return
		}
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		if _, err := io.WriteString(conn, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ssh\r\n\r\n"+banner); err != nil {
			t.Error(err)
			return
		}
		b := make([]byte, len(data))
		if _, err = io.ReadFull(buf.Reader, b); err != nil || string(b) != data {
			t.Error(err, string(b))
			return
		}
		_, _ = conn.Write(b)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	buf := new(bytes.Buffer)
	if err := cli.Proxy(ctx, strings.NewReader(data), buf); err != nil || buf.String() != banner+data {
		t.Fatal(err, buf.String())
	}
}

func TestWarnExpiry(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	const day = 24 * time.Hour
	for _, tc := range []struct {
		device, server time.Duration
		want           []string
	}{
		{10*day + time.Second, 30*day + time.Second, nil},
		{10 * day, 31 * day, []string{"Device certificate expires", "miso login --renew"}},
		{11 * day, 30 * day, []string{"Controller certificate expires", "managed controller update"}},
		{0, -time.Second, []string{"Device certificate expired", "Controller certificate expired"}},
	} {
		_, dev := testCert(t, x509.ExtKeyUsageClientAuth, now.Add(tc.device))
		_, srv := testCert(t, x509.ExtKeyUsageServerAuth, now.Add(tc.server))
		var out bytes.Buffer
		warnExpiry(&out, Config{ClientCert: dev, ServerCA: srv}, now)
		msg := out.String()
		if (tc.want == nil && msg != "") || strings.Contains(msg, "BEGIN") {
			t.Fatalf("unexpected warning %q", msg)
		}
		for _, want := range tc.want {
			if !strings.Contains(msg, want) || !strings.Contains(msg, " UTC.") {
				t.Errorf("missing %q in %q", want, msg)
			}
		}
	}
}
