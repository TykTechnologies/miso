package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Only these public fields go to the operator. Never import a controller
// address, trust root or SSH host identity from a renewal request.
type renewal struct {
	Slot       string `json:"slot"`
	Generation string `json:"generation"`
	Previous   string `json:"previous_cert_pem"`
	Next       string `json:"client_cert_pem"`
}

func deviceCertificate(key ed25519.PrivateKey, now time.Time) (string, error) {
	const name = "device.internal"
	t := &x509.Certificate{
		Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: now.Add(-5 * time.Minute), NotAfter: now.Add(30 * 24 * time.Hour),
		BasicConstraintsValid: true, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, t, t, key.Public(), key)
	if err != nil {
		return "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

func saveRenewal(path string, v any) error {
	return writePrivateJSON(path, v, os.Rename)
}

// Use atomic replacement only for renewal under the enrollment lock. Initial
// setup uses a hard link so even concurrent content cannot be overwritten.
func writePrivateJSON(path string, v any, commit func(string, string) error) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".enroll-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(v)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return commit(f.Name(), path)
}

// The first invocation stages a public request. The second tests the new
// certificate against the assigned controller before switching the local pin.
// An expired leaf may prove local key continuity, never authorize a request.
func renew(ctx context.Context, dir string, key ed25519.PrivateKey, verify func(context.Context, Config, ed25519.PrivateKey) error) (string, error) {
	lock, err := enrollmentLock(dir)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	cfg := filepath.Join(dir, "config.json")
	if err := securePath(cfg, false); err != nil {
		return "", err
	}
	raw, err := os.ReadFile(cfg)
	if err != nil {
		return "", err
	}
	c, err := parseConfig(raw)
	if err != nil {
		return "", err
	}
	old, rest := pem.Decode([]byte(c.ClientCert))
	if old == nil || old.Type != "CERTIFICATE" || len(rest) != 0 {
		return "", errors.New("invalid existing device certificate")
	}
	leaf, err := x509.ParseCertificate(old.Bytes)
	if err != nil || !key.Public().(ed25519.PublicKey).Equal(leaf.PublicKey) {
		return "", errors.New("existing device key mismatch; contact the operator")
	}
	path := filepath.Join(dir, "renewal.json")
	err = securePath(path, false)
	if errors.Is(err, os.ErrNotExist) {
		now := time.Now().Truncate(time.Second)
		if !now.Add(30 * 24 * time.Hour).After(leaf.NotAfter) {
			return "", errors.New("renewal would not extend certificate validity")
		}
		next, err := deviceCertificate(key, now)
		if err != nil {
			return "", err
		}
		if err := saveRenewal(path, renewal{c.Slot, c.Generation, c.ClientCert, next}); err != nil {
			return "", err
		}
		return "Share only " + path + " with the workstation operator. After approval and activation, repeat miso login --renew.", nil
	}
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	var req renewal
	if json.Unmarshal(data, &req) != nil || req.Slot != c.Slot || req.Generation != c.Generation ||
		(req.Previous != c.ClientCert && req.Next != c.ClientCert) || req.Next == req.Previous {
		return "", errors.New("renewal does not match current enrollment")
	}
	activated := c.ClientCert == req.Next
	c.ClientCert = req.Next
	if err := verify(ctx, c, key); err != nil {
		return "", fmt.Errorf("renewal not confirmed, existing configuration retained: %w", err)
	}
	current, err := os.ReadFile(cfg)
	if err != nil || !bytes.Equal(raw, current) {
		return "", errors.New("configuration changed during renewal; check enrollment")
	}
	// A crash after rename may leave the request alongside the new config.
	if !activated {
		if err := saveRenewal(cfg, c); err != nil {
			return "", err
		}
	}
	if err := os.Remove(path); err != nil {
		return "", fmt.Errorf("renewed, but could not remove request: %w", err)
	}
	return "Device certificate renewed. The SSH identity and workstation are unchanged.", nil
}

func verifyRenewal(ctx context.Context, c Config, key ed25519.PrivateKey) error {
	conf, err := c.TLS(key)
	if err != nil {
		return err
	}
	return New(c, conf).verifyStatus(ctx)
}

func (c *Client) verifyStatus(ctx context.Context) error {
	r, err := c.Do(ctx, "status", Request{})
	if err == nil && r.Power == "" {
		return ErrUnavailable
	}
	return err
}
