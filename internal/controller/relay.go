package controller

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

func validRoute(r *http.Request) (string, bool) {
	if r.Method != "POST" || r.URL.RawQuery != "" || r.URL.RawPath != "" || !strings.HasPrefix(r.URL.Path, "/v1/me/") {
		return "", false
	}
	op := strings.TrimPrefix(r.URL.Path, "/v1/me/")
	switch op {
	case "preferences", "open", "hold", "sleep", "resize", "create", "status":
		return op, true
	case "ssh":
		return op, strings.EqualFold(r.Header.Get("Upgrade"), "ssh") && strings.EqualFold(r.Header.Get("Connection"), "Upgrade")
	}
	return "", false
}

// Recheck guest admission under the same lock as sleep. A sleep may have
// committed during the dial. In that case no client bytes can be forwarded.
func (s *Service) admitSSH(ctx context.Context, m *machine) error {
	select {
	case m.gate <- struct{}{}:
		defer func() { <-m.gate }()
	case <-ctx.Done():
		return ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	st, err := m.call(ctx, "attach", map[string]any{"device_ip": s.ip, "seconds": 90})
	if err != nil {
		return err
	}
	if st.State != "ready" {
		return errBusy
	}
	m.admitted.Add(1)
	return nil
}

// Only the assigned guest's private SSH port can be reached. A refused
// connection must not reset the idle timer or hold the reconciliation lock.
func (s *Service) relay(ctx context.Context, w http.ResponseWriter, r *http.Request, m *machine) {
	dialer := net.Dialer{Timeout: 4 * time.Second}
	upstream, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(m.IP, "22"))
	if err != nil {
		http.Error(w, "SSH unavailable", 503)
		return
	}
	defer upstream.Close()
	if err := s.admitSSH(ctx, m); err != nil {
		if errors.Is(err, errBusy) {
			http.Error(w, "SSH busy", 409)
		} else {
			http.Error(w, "SSH unavailable", 503)
		}
		return
	}
	defer m.admitted.Add(-1)
	dst, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer func() {
		_ = dst.SetDeadline(time.Now())
		_ = upstream.SetDeadline(time.Now())
		_ = dst.Close()
	}()
	// An HTTP upgrade outlives the request deadlines. Stop both directions
	// at the pinned leaf's expiry even between corporate identity checks.
	expires := r.TLS.PeerCertificates[0].NotAfter
	if !time.Now().Before(expires) || dst.SetDeadline(expires) != nil || upstream.SetDeadline(expires) != nil {
		return
	}
	if _, err = io.WriteString(dst, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: ssh\r\n\r\n"); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, rw.Reader); done <- struct{}{} }()
	go func() { _, _ = io.Copy(dst, upstream); done <- struct{}{} }()
	check := time.NewTicker(45 * time.Second)
	defer check.Stop()
	for {
		select {
		case <-done:
			return
		case <-check.C:
			if !m.allows(r.Context(), s.who, r.RemoteAddr, r.TLS) {
				return
			}
		}
	}
}

// Require the actual SSH identification string before reporting open as ready.
func (s *Service) CheckSSH() {
	s.banner = func(ctx context.Context, ip string) bool {
		dialer := net.Dialer{Timeout: 2 * time.Second}
		conn, err := dialer.DialContext(ctx, "tcp4", net.JoinHostPort(ip, "22"))
		if err != nil {
			return false
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [8]byte
		_, err = io.ReadFull(conn, b[:])
		return err == nil && string(b[:]) == "SSH-2.0-"
	}
}
