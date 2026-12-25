// Package main serves a small outbound HTTPS CONNECT gateway. The guest subnet
// has no default route. Only its security group may talk to this port. Do not
// give the gateway a path to credentials or permit CONNECT to private services.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"
)

var fqdn = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// Use exact service names only. Domain wildcards make user-hosted subdomains
// unintentional escape hatches.
type policy map[string]bool

func parsePolicy(contents string) (policy, error) {
	p := policy{}
	for i, line := range strings.Split(contents, "\n") {
		name := strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		if name == "" {
			continue
		}
		if len(name) > 253 || !fqdn.MatchString(name) || net.ParseIP(name) != nil || p[name] {
			return nil, fmt.Errorf("invalid or duplicate service at line %d", i+1)
		}
		p[name] = true
	}
	if len(p) == 0 {
		return nil, errors.New("empty service list")
	}
	return p, nil
}

func publicIPv4(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	// Exclude shared address space, non-global IANA special-purpose, and
	// benchmark/documentation ranges. The VPC has no other private routes.
	for _, s := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4"} {
		if netip.MustParsePrefix(s).Contains(ip) {
			return false
		}
	}
	return true
}

// Inspect the original ClientHello with the Go TLS decoder, aborting before
// negotiating a session. Neither TLS alerts nor cleartext reach the client.
// Forward the identical bytes to the pinned destination after validating SNI.
type probe struct {
	net.Conn
	reader io.Reader
}

func (p probe) Read(b []byte) (int, error)  { return p.reader.Read(b) }
func (p probe) Write(b []byte) (int, error) { return len(b), nil }

func hello(conn net.Conn, r io.Reader, name string) ([]byte, error) {
	var original bytes.Buffer
	capture := probe{conn, io.TeeReader(io.LimitReader(r, 65536), &original)}
	matched := errors.New("matched")
	denied := errors.New("denied")
	c := tls.Server(capture, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetConfigForClient: func(ch *tls.ClientHelloInfo) (*tls.Config, error) {
			if strings.EqualFold(ch.ServerName, name) {
				return nil, matched
			}
			return nil, denied
		},
	})
	if err := c.Handshake(); !errors.Is(err, matched) {
		return nil, denied
	}
	return original.Bytes(), nil
}

func (allow policy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.RequestURI)
	host = strings.ToLower(host)
	if r.Method != http.MethodConnect || err != nil || port != "443" || !allow[host] || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
		http.Error(w, "denied", http.StatusForbidden)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", host+".")
	if err != nil || len(addresses) == 0 {
		http.Error(w, "unavailable", 502)
		return
	}
	for _, ip := range addresses {
		if !publicIPv4(ip) {
			http.Error(w, "denied", 403)
			return
		}
	}
	// Connect to the previously checked numeric address, with no second DNS lookup.
	h, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "unsupported", 500)
		return
	}
	client, rw, err := h.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	raw, err := hello(client, rw.Reader, host)
	if err != nil {
		return
	}
	dialer := net.Dialer{Timeout: 10 * time.Second}
	server, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(addresses[0].String(), "443"))
	if err != nil {
		return
	}
	defer server.Close()
	// Limit even a stalled tunnel; callers can reconnect and re-check policy.
	until := time.Now().Add(90 * time.Minute)
	_ = client.SetDeadline(until)
	_ = server.SetDeadline(until)
	if _, err = server.Write(raw); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(server, rw.Reader); done <- struct{}{} }()
	go func() { _, _ = io.Copy(client, server); done <- struct{}{} }()
	<-done
}

func main() {
	addr := flag.String("listen", "", "private IPv4:3128 on the transit subnet")
	filename := flag.String("allow", "", "service allowlist file")
	flag.Parse()
	host, err := netip.ParseAddrPort(*addr)
	if err != nil || !host.Addr().Is4() || !host.Addr().IsPrivate() || host.Port() != 3128 {
		log.Fatal("private IPv4:3128 required")
	}
	buf, err := os.ReadFile(*filename)
	if err != nil {
		log.Fatal(err)
	}

	allow, err := parsePolicy(string(buf))
	if err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Addr: *addr, Handler: allow, ReadHeaderTimeout: 8 * time.Second, WriteTimeout: 15 * time.Second, IdleTimeout: 30 * time.Second, MaxHeaderBytes: 8192}
	log.Fatal(srv.ListenAndServe())
}
