package guest

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"time"
)

func serverTLS(cert tls.Certificate, controllerCA []byte) (*tls.Config, error) {
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(controllerCA) {
		return nil, errors.New("invalid controller client CA")
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert},
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool,
		SessionTicketsDisabled: true,
	}, nil
}

type api struct {
	gate *Gate
	stop func() outcome
}

func (a api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || ip != a.gate.cfg.ControllerIP || r.TLS == nil || len(r.TLS.VerifiedChains) == 0 ||
		len(r.TLS.PeerCertificates) == 0 || !time.Now().Before(r.TLS.PeerCertificates[0].NotAfter) {
		http.Error(w, "forbidden", 403)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.RawQuery != "" {
		http.Error(w, "bad request", 400)
		return
	}
	decode := func(v any) bool {
		d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
		d.DisallowUnknownFields()
		if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
			http.Error(w, "bad request", 400)
			return false
		}
		return true
	}
	var s Status
	switch r.Method + " " + r.URL.Path {
	case "GET /v1/status":
		s = a.gate.Status()
	case "POST /v1/status":
		var window SleepWindow
		if !decode(&window) {
			return
		}
		if window.IdleSeconds < 900 || window.IdleSeconds > 14400 || window.GraceSeconds < 60 || window.GraceSeconds > 3600 {
			http.Error(w, "invalid sleep window", 400)
			return
		}
		s = a.gate.statusWith(window)
	case "POST /v1/attach":
		var req struct {
			IP      string `json:"device_ip"`
			Seconds int    `json:"seconds"`
		}
		if !decode(&req) {
			return
		}
		s, err = a.gate.Attach(req.IP, req.Seconds)
	case "POST /v1/hold":
		var req struct {
			Seconds int `json:"seconds"`
		}
		if !decode(&req) {
			return
		}
		s, err = a.gate.Hold(req.Seconds)
	case "POST /v1/sleep":
		var req struct {
			Nonce  string `json:"nonce"`
			Manual bool   `json:"manual"`
		}
		if !decode(&req) {
			return
		}
		var epoch string
		s, epoch, err = a.gate.Commit(req.Nonce, req.Manual)
		if err == nil {
			log.Print("guest sleep committed")
			// A disconnected client cannot cancel or duplicate a submitted operation.
			go func() {
				result := a.stop()
				if err := a.gate.Outcome(epoch, result); err != nil {
					log.Print("guest outcome persistence failed")
				}
				log.Printf("guest stop outcome=%d", result)
			}()
		}
	default:
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if errors.Is(err, ErrBusy) {
		w.WriteHeader(409)
	} else if err != nil {
		log.Print("guest failed to persist state")
		http.Error(w, "unavailable", 503)
		return
	}
	_ = json.NewEncoder(w).Encode(s)
}
