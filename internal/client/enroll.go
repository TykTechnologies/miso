package client

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

// Installed out of band by device management. Only the public controller
// identity belongs here. The caller cannot select an enrollment endpoint.
const enrollmentPath = "/etc/miso/enrollment.json"

// A private distribution can bundle its public trust anchor at build time.
// No flag, working-directory file, or environment variable may select it.
var enrollmentBootstrap string

func managedEnrollment(publicEnrollment string) (Config, error) {
	if publicEnrollment != "" {
		if enrollmentBootstrap != "" || len(publicEnrollment) > 16384 {
			return Config{}, errors.New("ambiguous or oversized bundled controller identity")
		}
		return parseEnrollment([]byte(publicEnrollment))
	}
	if enrollmentBootstrap == "" {
		return readEnrollment(enrollmentPath, 0)
	}
	if len(enrollmentBootstrap) > base64.StdEncoding.EncodedLen(16384) {
		return Config{}, errors.New("invalid bundled controller identity")
	}
	raw, err := base64.StdEncoding.Strict().DecodeString(enrollmentBootstrap)
	if err != nil || len(raw) > 16384 {
		return Config{}, errors.New("invalid bundled controller identity")
	}
	return parseEnrollment(raw)
}

var errNoManagedEnrollment = errors.New("self-service is not configured on this Mac. Use miso login for manual enrollment")

func readEnrollment(path string, owner uint32) (Config, error) {
	for _, p := range []string{filepath.Dir(path), path} {
		st, err := os.Lstat(p)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return Config{}, errNoManagedEnrollment
			}
			return Config{}, err
		}
		if st.Sys().(*syscall.Stat_t).Uid != owner || st.Mode().Perm()&0022 != 0 || (p == path && (!st.Mode().IsRegular() || st.Size() > 16384)) || (p != path && !st.IsDir()) {
			return Config{}, errors.New("expected a protected, root-owned enrollment file and directory")
		}
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return Config{}, err
	}
	return parseEnrollment(raw)
}

func parseEnrollment(raw []byte) (Config, error) {
	var c Config
	var err error
	if err = decodeFields(raw, map[string]any{"address": &c.Address, "server_ca_pem": &c.ServerCA}); err != nil {
		return Config{}, err
	}
	if _, err = controllerAddress(c.Address); err != nil {
		return Config{}, err
	}
	if err = verifyControllerPin(c.ServerCA); err != nil {
		return Config{}, err
	}
	return c, nil
}

func createMachine(ctx context.Context, dir, publicEnrollment string, op operation) error {
	c, err := enrollmentConfig(ctx, dir, publicEnrollment, op)
	if err != nil {
		return err
	}
	if _, err = prepareRequest(ctx, dir); err != nil {
		return err
	}
	pub, key, err := requestKey(ctx, dir, filepath.Join(dir, "public.json"))
	if err != nil {
		return err
	}
	c.ClientCert = pub.Certificate
	conf, err := c.TLS(key)
	clear(key)
	if err != nil {
		return err
	}
	conf.SessionTicketsDisabled = true
	fmt.Fprintln(os.Stderr, "Requesting your workstation over company Tailscale. Run miso machine create again to resume.")
	raw, err := New(c, conf).enroll(ctx, pub)
	if err != nil {
		return err
	}
	// Keep the ordinary, separate status check on 443 before persisting anything.
	return finishAssignment(ctx, dir, raw)
}

// Each poll authenticates with a fresh TLS handshake and the same Keychain
// device. No session token, redirect, server-supplied host or VM ID is needed.
func (c *Client) enroll(ctx context.Context, pub publicRequest) ([]byte, error) {
	addr, err := controllerAddress(c.cfg.Address)
	if err != nil {
		return nil, err
	}
	target := "https://" + netip.AddrPortFrom(addr.Addr(), 8443).String() + "/v1/enroll"
	body, err := json.Marshal(pub)
	if err != nil {
		return nil, err
	}
	// A healthy serial queue can take longer than one guest launch. Keep
	// polling while it advances, with the same 15-minute stall timeout.
	var progress queueProgress
	stalled := time.NewTimer(15 * time.Minute)
	defer stalled.Stop()
	delay := time.Second
	for {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := c.http.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, fmt.Errorf("enrollment failed. Check company Tailscale and the managed controller configuration: %w", err)
		}
		if resp.StatusCode == http.StatusOK {
			defer resp.Body.Close()
			raw, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
			if err != nil || len(raw) > 16384 {
				return nil, errors.New("invalid workstation assignment")
			}
			assigned, err := parseAssignment(raw, false)
			if err != nil {
				return nil, err
			}
			if assigned.Address != c.cfg.Address || assigned.ServerCA != c.cfg.ServerCA || assigned.ClientCert != pub.Certificate || assigned.HostKey == pub.SSH {
				return nil, errors.New("assignment does not match this device or the managed controller")
			}
			return raw, nil
		}
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusAccepted:
			if progress.advanced(resp.Header.Get("Miso-Admissions")) {
				stalled.Reset(15 * time.Minute)
			}
			select {
			case <-stalled.C:
				return nil, errors.New("no enrollment progress for 15 minutes. Retry miso machine create on this Mac")
			case <-ctx.Done():
				return nil, fmt.Errorf("waiting for workstation assignment: %w", ctx.Err())
			case <-time.After(delay):
				delay = min(10*time.Second, delay*2)
			}
		case http.StatusConflict:
			return nil, errors.New("workstation assignment conflict. Contact the operator to verify your device")
		case http.StatusTooManyRequests:
			return nil, errors.New("workstation enrollment capacity reached. Retry miso machine create later")
		default:
			return nil, statusError(resp.StatusCode)
		}
	}
}

type queueProgress struct{ highest int }

// Bound extensions even if a controller restarts or repeats old responses.
func (p *queueProgress) advanced(header string) bool {
	count, err := strconv.Atoi(header)
	if err != nil || count <= p.highest || count > 59 {
		return false
	}
	p.highest = count
	return true
}
