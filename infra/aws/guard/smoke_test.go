package guard

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"
)

// Opt in to verified public HTTPS handshakes. The transport is local to the
// test and neither inherits a proxy nor uses credentials.
func localProxyClient(t *testing.T) (*http.Client, policy) {
	t.Helper()
	data, err := os.ReadFile("services.txt")
	if err != nil {
		t.Fatal(err)
	}
	allow, err := parsePolicy(string(data))
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(allow)
	t.Cleanup(srv.Close)
	addr, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	transport := &http.Transport{Proxy: http.ProxyURL(addr)}
	t.Cleanup(transport.CloseIdleConnections)
	client := http.Client{Timeout: 15 * time.Second, Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return &client, allow
}

func TestPublicHTTPS(t *testing.T) {
	if mode := os.Getenv("MISO_GUARD_SMOKE"); mode != "1" && mode != "all" {
		t.Skip("requires internet access")
	}
	client, allow := localProxyClient(t)
	targets := []string{"https://api.github.com", "https://registry.npmjs.org", "https://proxy.golang.org"}
	if os.Getenv("MISO_GUARD_SMOKE") == "all" {
		targets = nil
		for host := range allow {
			if host == "ec2.us-east-2.amazonaws.com" || host == "secretsmanager.us-east-2.amazonaws.com" {
				continue
			}
			targets = append(targets, "https://"+host)
		}
	}
	for _, target := range targets {
		resp, err := client.Head(target)
		if err != nil {
			t.Error(err)
			continue
		}
		resp.Body.Close()
		if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
			t.Errorf("unverified connection to %s", target)
		}
	}
}

// Exercise real artifact paths. A TLS handshake alone can hide blocked CDN redirects.
func TestDeveloperDownloads(t *testing.T) {
	if os.Getenv("MISO_GUARD_SMOKE") != "all" {
		t.Skip("requires internet access")
	}
	client, _ := localProxyClient(t)
	client.CheckRedirect = nil
	for _, target := range []string{
		"https://dl.k8s.io/release/v1.34.1/bin/linux/amd64/kubectl.sha256",
		"https://index.crates.io/config.json",
		"https://repo.maven.apache.org/maven2/org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0.pom",
		"https://api.nuget.org/v3/index.json",
		"https://proxy.golang.org/golang.org/x/text/@v/v0.22.0.info",
		"https://rubygems.org/api/v1/gems/rake.json",
	} {
		resp, err := client.Get(target)
		if err != nil {
			t.Error(err)
			continue
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 {
			t.Errorf("%s returned %s", target, resp.Status)
		}
	}
}
