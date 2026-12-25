package client

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/TykTechnologies/miso/internal/guest"
	"github.com/TykTechnologies/miso/internal/policy"
)

type Client struct {
	cfg  Config
	tls  *tls.Config
	http *http.Client
}
type Request struct {
	Preferences *policy.Preferences `json:"preferences,omitempty"`
	Generation  string              `json:"generation"`
	Seconds     int                 `json:"seconds,omitempty"`
	Size        string              `json:"size,omitempty"`
}
type Response struct {
	Policy        *policy.Effective `json:"policy,omitempty"`
	Power         string            `json:"power"`
	Guest         guest.Status      `json:"guest"`
	Size          string            `json:"size"`
	Request       string            `json:"request,omitempty"`
	RequestedSize string            `json:"requested_size,omitempty"`
	RequestedAt   time.Time         `json:"requested_at,omitzero"`
}

var (
	ErrUnauthorized = errors.New("device authorization denied; verify company Tailscale and enrollment")
	ErrBusy         = errors.New("workstation busy or operation disallowed")
	ErrUnavailable  = errors.New("controller unavailable; verify company Tailscale")
	ErrGeneration   = errors.New("workstation generation mismatch; re-enrollment required")
)

func New(c Config, conf *tls.Config) *Client {
	return &Client{cfg: c, tls: conf, http: &http.Client{
		Transport: &http.Transport{
			Proxy: nil, TLSClientConfig: conf, DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 8192, TLSHandshakeTimeout: 5 * time.Second,
			DialContext: (&net.Dialer{Timeout: 5 * time.Second}).DialContext, ResponseHeaderTimeout: 18 * time.Second,
		}, Timeout: 25 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}
func (c *Client) request(ctx context.Context, action string, in Request) (*http.Request, error) {
	in.Generation = c.cfg.Generation
	body, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	target := url.URL{Scheme: "https", Host: c.cfg.Address, Path: "/v1/me/" + action}
	req, err := http.NewRequestWithContext(ctx, "POST", target.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

func statusError(code int) error {
	switch code {
	case 401, 403:
		return ErrUnauthorized
	case 409:
		return ErrBusy
	case http.StatusFailedDependency:
		return errors.New("controller idle policy unavailable, contact the workstation operator")
	case 503:
		return ErrUnavailable
	default:
		return fmt.Errorf("unexpected controller status %d", code)
	}
}

func (c *Client) Do(ctx context.Context, action string, in Request) (Response, error) {
	var r Response
	switch action {
	case "status", "open", "hold", "sleep", "create", "resize":
	case "preferences":
		if in.Preferences == nil {
			return r, errors.New("missing hibernation preferences")
		}
		if err := in.Preferences.Validate(); err != nil {
			return r, err
		}
	default:
		return r, errors.New("unsupported operation")
	}
	req, err := c.request(ctx, action, in)
	if err != nil {
		return r, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		// VerifyDevice rejects an unlisted fingerprint before HTTP. TLS 1.3
		// can deliver bad_certificate during the first response read, when
		// Go wraps its unexported TLS alert in a remote net.OpError.
		var remote *net.OpError
		if errors.As(err, &remote) && remote.Op == "remote error" && remote.Err.Error() == "tls: bad certificate" {
			return r, ErrUnauthorized
		}
		return r, fmt.Errorf("%w: %w", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnprocessableEntity && (action == "hold" || action == "preferences") {
		return r, errors.New("duration outside company policy, check limits with miso config show --effective")
	}
	if action == "preferences" && resp.StatusCode == http.StatusNotFound {
		return r, errPolicyUnsupported
	}
	if action == "preferences" && resp.StatusCode == http.StatusBadRequest {
		return r, errors.New("preferences rejected, check your workstation enrollment and configuration")
	}
	if resp.StatusCode != 200 && resp.StatusCode != 202 && resp.StatusCode != 409 {
		return r, statusError(resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32769))
	if err != nil || len(b) > 32768 || json.Unmarshal(b, &r) != nil {
		return Response{}, errors.New("invalid controller response")
	}
	if (r.Guest.Generation != "" && r.Guest.Generation != c.cfg.Generation) ||
		(r.Guest.State == "ready" && r.Guest.Generation == "") {
		return Response{}, ErrGeneration
	}
	// A challenge is private to the controller and the guest.
	r.Guest.Nonce = ""
	if resp.StatusCode == 409 || action == "open" && resp.StatusCode == 202 {
		return r, ErrBusy
	}
	if action == "preferences" && (resp.StatusCode != http.StatusOK || r.Policy == nil) {
		return Response{}, errPolicyUnsupported
	}
	return r, nil
}

// Open is the only retried power operation. Every retry is bound to the same enrolled
// generation, and targets an idempotent controller operation.
func (c *Client) Open(ctx context.Context) (Response, error) {
	ctx, cancel := context.WithTimeout(ctx, 9*time.Minute)
	defer cancel()
	delay := time.Second
	for {
		r, err := c.Do(ctx, "open", Request{})
		if err == nil && r.Power == "running" && r.Guest.State == "ready" {
			return r, nil
		}
		if err != nil && !errors.Is(err, ErrBusy) && !errors.Is(err, ErrUnavailable) {
			return Response{}, err
		}
		var invalidCert *tls.CertificateVerificationError
		if errors.As(err, &invalidCert) {
			return Response{}, err
		}
		if r.Guest.Reason == "uncertain_stop" || r.Guest.Reason == "state_unavailable" {
			return Response{}, errors.New("guest safety gate requires operator recovery")
		}
		select {
		case <-ctx.Done():
			return Response{}, fmt.Errorf("waiting for workstation: %w", ctx.Err())
		case <-time.After(delay):
			delay = min(8*time.Second, delay*2)
		}
	}
}

func (c *Client) Proxy(ctx context.Context, src io.Reader, dst io.Writer) error {
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 8 * time.Second}, Config: c.tls}
	conn, err := dialer.DialContext(ctx, "tcp", c.cfg.Address)
	if err != nil {
		return err
	}
	defer conn.Close()
	cancel := context.AfterFunc(ctx, func() { conn.Close() })
	defer cancel()
	if err = conn.SetDeadline(time.Now().Add(20 * time.Second)); err != nil {
		return err
	}
	req, err := c.request(ctx, "ssh", Request{})
	if err != nil {
		return err
	}
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Upgrade", "ssh")
	if err = req.Write(conn); err != nil {
		return err
	}
	// Reuse the same buffered reader for the SSH banner: it may have arrived
	// in the TCP segment carrying the 101 headers.
	in := bufio.NewReader(conn)
	resp, err := http.ReadResponse(in, req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 101 {
		return statusError(resp.StatusCode)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "ssh") || !strings.EqualFold(resp.Header.Get("Connection"), "upgrade") {
		return errors.New("unexpected SSH relay protocol")
	}
	if err = conn.SetDeadline(time.Time{}); err != nil {
		return err
	}
	go func() {
		if _, err := io.Copy(conn, src); err != nil {
			conn.Close()
			return
		}
		_ = conn.(*tls.Conn).CloseWrite()
	}()
	_, err = io.Copy(dst, in)
	return err
}
