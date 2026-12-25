package guest

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/TykTechnologies/miso/internal/deployment"
)

func TestNetworkConfig(t *testing.T) {
	for _, ip := range []string{"0.0.0.0", deployment.TeamNetwork + ".85", deployment.PrimaryNetwork + ".42", "fd00::1", "100.65.1.1"} {
		if _, err := parseConfig([]byte(strings.Replace(configJSON, deployment.PrimaryNetwork+".85", ip, 1))); err == nil {
			t.Fatal(ip)
		}
	}
	for _, cidr := range []string{"0.0.0.0/0", deployment.PrimaryNetwork + ".0/22", deployment.PrimaryNetwork + ".7/24", deployment.PrimaryNetwork + ".0/28"} {
		if _, err := parseConfig([]byte("{\"network_cidr\":\"" + cidr + "\"," + configJSON[1:])); err == nil {
			t.Fatal(cidr)
		}
	}
}

func TestGuestMTLS(t *testing.T) {
	issue := func(usage x509.ExtKeyUsage) (tls.Certificate, []byte) {
		t.Helper()
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{SerialNumber: big.NewInt(int64(usage)), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
			BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{usage}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
		if err != nil {
			t.Fatal(err)
		}
		return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	server, serverPEM := issue(x509.ExtKeyUsageServerAuth)
	controller, controllerPEM := issue(x509.ExtKeyUsageClientAuth)
	stranger, _ := issue(x509.ExtKeyUsageClientAuth)
	cfg, err := serverTLS(server, controllerPEM)
	if err != nil {
		t.Fatal(err)
	}
	x := simulated(t)
	x.cfg.ControllerIP = "127.0.0.1"
	x.eligible(t)
	var submissions atomic.Int32
	start := make(chan struct{}, 1)
	ts := httptest.NewUnstartedServer(api{x.Gate, func() outcome {
		submissions.Add(1)
		start <- struct{}{}
		return accepted
	}})
	ts.TLS = cfg
	ts.Config.ErrorLog = log.New(io.Discard, "", 0)
	ts.StartTLS()
	defer ts.Close()
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(serverPEM)
	client := func(certs ...tls.Certificate) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: certs}, DisableKeepAlives: true}, Timeout: 5 * time.Second}
	}
	for _, c := range []*http.Client{client(), client(stranger)} {
		if r, err := c.Get(ts.URL + "/v1/status"); err == nil {
			r.Body.Close()
			t.Fatal("untrusted TLS accepted")
		}
	}
	httpClient := client(controller)
	call := func(path, body string, code int) Status {
		t.Helper()
		method := "POST"
		if body == "" {
			method = "GET"
		}
		req, err := http.NewRequest(method, ts.URL+"/v1/"+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("X-Forwarded-For", "100.80.1.2")
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != code {
			t.Fatalf("%s: got %d want %d", path, resp.StatusCode, code)
		}
		var s Status
		if code == 200 && json.NewDecoder(resp.Body).Decode(&s) != nil {
			t.Fatal("bad response")
		}
		return s
	}
	for _, invalid := range []string{
		`{"idle_seconds":899,"grace_seconds":60}`, `{"idle_seconds":14401,"grace_seconds":60}`,
		`{"idle_seconds":900,"grace_seconds":59}`, `{"idle_seconds":900,"grace_seconds":3601}`,
		`{"idle_seconds":900}`, `{"idle_seconds":900,"grace_seconds":60,"manual":true}`,
		`{"idle_seconds":900,"grace_seconds":60,"valid_until":"bad"}`,
	} {
		call("status", invalid, 400)
	}
	slow := call("status", `{"idle_seconds":14400,"grace_seconds":3600}`, 200)
	if slow.Reason != "idle" || slow.Nonce == "" {
		t.Fatal(slow)
	}
	call("sleep", `{"nonce":"`+slow.Nonce+`","manual":false}`, 409)
	stale := call("status", `{"idle_seconds":900,"grace_seconds":60,"valid_until":"2000-01-01T00:00:00Z"}`, 200)
	if stale.Nonce != "" {
		t.Fatal("expired schedule produced a challenge")
	}
	call("attach", `{"device_ip":"100.80.1.2","seconds":180}`, 409)
	call("hold", `{"seconds":1,"instance":"other"}`, 400)
	call("hold", `{"seconds":1}{}`, 400)
	call("hold", `{"seconds":999999}`, 409)
	call("sleep", `{"nonce":"stale","manual":true}`, 409)
	call("hold", `{"seconds":1}`, 200)
	call("attach", `{"device_ip":"127.0.0.1","seconds":180}`, 200)
	x.idle(40 * time.Minute)
	s := call("status", "", 200)
	if s.Reason != "eligible" || s.Generation != x.cfg.Generation || s.Nonce == "" {
		t.Fatal(s)
	}
	body := `{"nonce":"` + s.Nonce + `","manual":false}`
	result := call("sleep", body, 200)
	if result.State != "draining" {
		t.Fatal(result)
	}
	select {
	case <-start:
	case <-time.After(5 * time.Second):
		t.Fatal("not submitted")
	}
	call("sleep", body, 409)
	if submissions.Load() != 1 {
		t.Fatal("duplicate submission")
	}
}

func TestRejectUnpinnedPeer(t *testing.T) {
	x := simulated(t)
	req := httptest.NewRequest("GET", "https://localhost/v1/status", nil)
	req.RemoteAddr = deployment.PrimaryNetwork + ".86:3333"
	req.TLS.VerifiedChains = [][]*x509.Certificate{{{}}}
	req.TLS.PeerCertificates = []*x509.Certificate{{NotAfter: time.Now().Add(time.Hour)}}
	req.Header.Set("X-Forwarded-For", x.cfg.ControllerIP)
	out := httptest.NewRecorder()
	api{x.Gate, nil}.ServeHTTP(out, req)
	if out.Code != 403 {
		t.Fatal(out.Code)
	}
}
