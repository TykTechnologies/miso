package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestManagedEnrollment(t *testing.T) {
	dir := t.TempDir()
	owner := uint32(os.Geteuid())
	path := filepath.Join(dir, "enrollment.json")
	if _, err := readEnrollment(path, owner); err == nil || !strings.Contains(err.Error(), "miso login") {
		t.Fatal("missing managed file needs an explicit fallback", err)
	}
	_, server := testCert(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	raw := fmt.Sprintf(`{"address":"100.64.0.1:443","server_ca_pem":%q}`, server)
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0644); err != nil {
			t.Fatal(err)
		}
	}
	for _, bad := range []string{
		strings.Replace(raw, "100.64.0.1", "127.0.0.1", 1),
		strings.Replace(raw, "443", "8443", 1),
		strings.Replace(raw, "address", "Address", 1),
		strings.Replace(raw, "{", `{"address":"100.64.0.2:443",`, 1),
		strings.Replace(raw, "{", `{"slot":"mine",`, 1),
		strings.Replace(raw, "CERTIFICATE", "BROKEN", 1),
		raw + raw, raw + strings.Repeat(" ", 16384),
	} {
		write(bad)
		if _, err := readEnrollment(path, owner); err == nil {
			t.Error("accepted invalid controller bootstrap")
		}
	}
	write(raw)
	cfg, err := readEnrollment(path, owner)
	if err != nil || cfg.Address != "100.64.0.1:443" || cfg.ServerCA != server {
		t.Fatal("invalid bootstrap", err)
	}
	if _, err := readEnrollment(path, owner+1); err == nil {
		t.Error("accepted another owner")
	}
	for _, v := range []string{path, dir} {
		if err := os.Chmod(v, 0775); err != nil {
			t.Fatal(err)
		}
		if _, err := readEnrollment(path, owner); err == nil {
			t.Error("accepted writable bootstrap")
		}
		if err := os.Chmod(v, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(path, path+".link"); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnrollment(path+".link", owner); err == nil {
		t.Error("followed file symlink")
	}
	parentLink := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(dir, parentLink); err != nil {
		t.Fatal(err)
	}
	if _, err := readEnrollment(filepath.Join(parentLink, "enrollment.json"), owner); err == nil {
		t.Error("followed directory symlink")
	}
}

func TestSelfServiceWire(t *testing.T) {
	c := sampleConfig(t)
	server, ca := testCert(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	cert, device := testCert(t, x509.ExtKeyUsageClientAuth, time.Now().Add(time.Hour))
	c.ServerCA, c.ClientCert = ca, device
	pub := publicRequest{Certificate: device, SSH: sampleConfig(t).HostKey}
	public, _ := json.Marshal(pub)
	assignment, _ := json.Marshal(c)
	var attempts atomic.Int32
	var status atomic.Int32
	var payload atomic.Value
	payload.Store(assignment)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		if err != nil || !bytes.Equal(raw, public) || r.Method != "POST" || r.URL.RequestURI() != "/v1/enroll" || r.Host != "100.68.90.2:8443" || r.Header.Get("Content-Type") != "application/json" {
			t.Error("unexpected enrollment payload or target")
		}
		if r.TLS.Version != tls.VersionTLS13 || r.TLS.DidResume || r.TLS.ServerName != serverName || len(r.TLS.PeerCertificates) != 1 || !bytes.Equal(r.TLS.PeerCertificates[0].Raw, cert.Certificate[0]) {
			t.Error("expected fresh mTLS")
		}
		n := attempts.Add(1)
		code := int(status.Load())
		if code == 0 {
			if n == 1 {
				code = 202
			} else {
				code = 200
			}
		}
		if code == 307 {
			w.Header().Set("Location", "/redirected")
		}
		w.WriteHeader(code)
		if code == 200 {
			w.Write(payload.Load().([]byte))
		} else {
			fmt.Fprint(w, "untrusted message")
		}
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{server}, ClientAuth: tls.RequireAnyClientCert}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	makeClient := func(ca string) *Client {
		cfg := Config{Address: c.Address, ServerCA: ca, ClientCert: device}
		conf, err := cfg.TLS(cert.PrivateKey.(ed25519.PrivateKey))
		if err != nil {
			t.Fatal(err)
		}
		conf.SessionTicketsDisabled = true
		cli := New(cfg, conf)
		transport := cli.http.Transport.(*http.Transport)
		if transport.Proxy != nil || !transport.DisableKeepAlives {
			t.Fatal("unexpected proxy or connection reuse")
		}
		transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
			if address != "100.68.90.2:8443" {
				t.Error("unexpected destination")
			}
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		}
		return cli
	}
	cli := makeClient(ca)
	got, err := cli.enroll(t.Context(), pub)
	if err != nil || !bytes.Equal(got, assignment) || attempts.Load() != 2 {
		t.Fatal("did not poll with a stable identity", err)
	}
	for _, code := range []int{403, 409, 429, 503, 307, 400} {
		status.Store(int32(code))
		before := attempts.Load()
		if _, err := cli.enroll(t.Context(), pub); err == nil || strings.Contains(err.Error(), "untrusted") || attempts.Load() != before+1 {
			t.Errorf("unsafe status handling %d: %v", code, err)
		}
	}
	status.Store(202)
	ctx, cancel := context.WithTimeout(t.Context(), 75*time.Millisecond)
	defer cancel()
	if _, err := cli.enroll(ctx, pub); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("timeout did not stop enrollment", err)
	}
	status.Store(200)
	_, other := testCert(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	before := attempts.Load()
	if _, err := makeClient(other).enroll(t.Context(), pub); err == nil || attempts.Load() != before {
		t.Fatal("sent request to unpinned server")
	}
	for _, alter := range []func(*Config){
		func(next *Config) { next.Address = "100.68.90.3:443" },
		func(next *Config) { next.ServerCA = other },
		func(next *Config) { next.ClientCert = other },
		func(next *Config) { next.HostKey = pub.SSH },
		func(next *Config) { next.DeviceAccount = true },
	} {
		next := c
		alter(&next)
		raw, _ := json.Marshal(next)
		payload.Store(raw)
		if _, err := cli.enroll(t.Context(), pub); err == nil {
			t.Fatal("accepted altered assignment")
		}
	}
	for _, bad := range []string{
		string(assignment) + strings.Repeat(" ", 16384),
		strings.Replace(string(assignment), "{", `{"device_account":false,`, 1),
		strings.Replace(string(assignment), "{", `{"slot":"slot-a",`, 1),
	} {
		payload.Store([]byte(bad))
		if _, err := cli.enroll(t.Context(), pub); err == nil {
			t.Fatal("accepted malformed assignment")
		}
	}
	payload.Store(assignment)
	if got, err := cli.enroll(t.Context(), pub); err != nil || !bytes.Equal(got, assignment) {
		t.Fatal("resume after prior interrupted enrollment", err)
	}
}

func TestPrivateDistributionPin(t *testing.T) {
	prior := enrollmentBootstrap
	defer func() { enrollmentBootstrap = prior }()
	_, server := testCert(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	raw := func(addr string) string {
		return base64.StdEncoding.EncodeToString([]byte(fmt.Sprintf(`{"address":%q,"server_ca_pem":%q}`, addr, server)))
	}
	for _, bad := range []string{"malformed!", strings.Repeat("a", 23000), raw("127.0.0.1:443"), raw("100.64.0.1:8443")} {
		enrollmentBootstrap = bad
		if _, err := managedEnrollment(""); err == nil {
			t.Fatal("invalid distribution pin accepted")
		}
	}
	enrollmentBootstrap = raw("100.64.0.1:443")
	cfg, err := managedEnrollment("")
	if err != nil || cfg.Address != "100.64.0.1:443" || cfg.ServerCA != server {
		t.Fatal("approved distribution pin rejected", err)
	}
}

func TestInstallerIdentity(t *testing.T) {
	_, server := testCert(t, x509.ExtKeyUsageServerAuth, time.Now().Add(time.Hour))
	doc := fmt.Sprintf(`{"address":"100.64.0.1:443","server_ca_pem":%q}`, server)
	got, err := managedEnrollment(doc)
	if err != nil || got.Address != "100.64.0.1:443" || got.ServerCA != server {
		t.Fatal("installer identity was not used", err)
	}
	for _, invalid := range []string{"{}", doc + "{}", doc + strings.Repeat(" ", 16384),
		strings.Replace(doc, "100.64.0.1", "127.0.0.1", 1),
		strings.Replace(doc, "{", `{"private_key":"unexpected",`, 1)} {
		if _, err := managedEnrollment(invalid); err == nil {
			t.Fatal("accepted invalid installer identity")
		}
	}
	prior := enrollmentBootstrap
	defer func() { enrollmentBootstrap = prior }()
	enrollmentBootstrap = base64.StdEncoding.EncodeToString([]byte(doc))
	if _, err := managedEnrollment(doc); err == nil {
		t.Fatal("accepted two sources of bundled identity")
	}
}

func TestEnrollmentProgress(t *testing.T) {
	var q queueProgress
	for _, item := range []struct {
		value string
		want  bool
	}{
		{"", false}, {"-1", false}, {"0", false}, {"1", true}, {"1", false}, {"garbage", false}, {"19", true}, {"0", false}, {"18", false}, {"60", false}, {"59", true},
	} {
		if q.advanced(item.value) != item.want {
			t.Fatal(item)
		}
	}
}
