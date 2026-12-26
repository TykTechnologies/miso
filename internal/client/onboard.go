package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
)

// This file is the entire public handoff. A new developer does not have an
// assignment yet. The device public key stays constant through renewals.
type publicRequest struct {
	Certificate string `json:"client_cert_pem"`
	SSH         string `json:"ssh_public_key"`
}

func deviceAccount(certPEM string) (string, error) {
	block, rest := pem.Decode([]byte(certPEM))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || !bytes.Equal(pem.EncodeToMemory(block), []byte(certPEM)) {
		return "", errors.New("expected a single device certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return "", errors.New("invalid device certificate")
	}
	key, ok := cert.PublicKey.(ed25519.PublicKey)
	if !ok {
		return "", errors.New("expected an Ed25519 device key")
	}
	return fmt.Sprintf("pub-%x", sha256.Sum256(key)), nil
}

func enrollmentLock(dir string) (*os.File, error) {
	if err := securePath(dir, true); err != nil {
		return nil, err
	}
	f, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	if err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("cannot lock workstation directory: %w", err)
	}
	return f, nil
}

func unassigned(dir string) error {
	if _, err := os.Lstat(filepath.Join(dir, "config.json")); !errors.Is(err, os.ErrNotExist) {
		return errors.New("cannot replace an existing assignment")
	}
	return nil
}

func sshPublic(ctx context.Context, dir string) (string, error) {
	path := filepath.Join(dir, "id_ed25519")
	if err := securePath(path, false); err != nil {
		return "", err
	}
	raw, err := exec.CommandContext(ctx, "/usr/bin/ssh-keygen", "-y", "-P", "", "-f", path).Output()
	fields := strings.Fields(string(raw))
	if err != nil || len(fields) < 2 || fields[0] != "ssh-ed25519" {
		return "", errors.New("cannot verify dedicated SSH identity")
	}
	return fields[0] + " " + fields[1], nil
}

func requestKey(ctx context.Context, dir, path string) (publicRequest, ed25519.PrivateKey, error) {
	var req publicRequest
	if err := securePath(path, false); err != nil {
		return req, nil, err
	}
	raw, err := os.ReadFile(path)
	if err != nil || json.Unmarshal(raw, &req) != nil {
		return req, nil, errors.New("invalid enrollment request")
	}
	// Never instruct a developer to share a modified file with extra fields.
	canonical, err := json.Marshal(req)
	if err != nil || !bytes.Equal(raw, append(canonical, '\n')) {
		return req, nil, errors.New("unexpected enrollment request contents")
	}
	pub, err := sshPublic(ctx, dir)
	if err != nil || pub != req.SSH {
		return req, nil, errors.New("enrollment SSH identity mismatch")
	}
	c := Config{DeviceAccount: true, ClientCert: req.Certificate}
	key, err := c.keychainKey(ctx)
	if err != nil {
		return req, nil, err
	}
	block, _ := pem.Decode([]byte(req.Certificate)) // validated by deviceAccount
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !key.Public().(ed25519.PublicKey).Equal(cert.PublicKey) || time.Now().Before(cert.NotBefore) || !time.Now().Before(cert.NotAfter) {
		clear(key)
		return req, nil, errors.New("invalid or expired pending device certificate")
	}
	return req, key, nil
}

func prepareRequest(ctx context.Context, dir string) (string, error) {
	return prepareWithStore(ctx, dir, Config.storeKey)
}

// Generate both identities in private scratch space. No file is published
// until Keychain confirms the seed. A failed or cancelled prompt can be retried.
func stageRequest(ctx context.Context, dir string, store func(Config, context.Context, ed25519.PrivateKey) error) error {
	tmp, err := os.MkdirTemp(filepath.Dir(dir), ".miso-setup-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	private := filepath.Join(tmp, "id_ed25519")
	if err = exec.CommandContext(ctx, "/usr/bin/ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "", "-f", private).Run(); err != nil {
		return errors.New("could not generate workstation SSH key")
	}
	pub, err := sshPublic(ctx, tmp)
	if err != nil {
		return err
	}
	if err = os.Remove(private + ".pub"); err != nil {
		return err
	}
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	defer clear(key)
	cert, err := deviceCertificate(key, time.Now())
	if err != nil {
		return err
	}
	if err = writePrivateJSON(filepath.Join(tmp, "public.json"), publicRequest{cert, pub}, os.Link); err != nil {
		return err
	}
	if err = store(Config{DeviceAccount: true, ClientCert: cert}, ctx, key); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, "request.pending"))
}

// An interruption between the two links can leave the private key in place.
// Resume only if the staged identity is the exact same file.
func publishRequest(dir, pending string) error {
	for _, name := range []string{"id_ed25519", "public.json"} {
		src, dst := filepath.Join(pending, name), filepath.Join(dir, name)
		if err := os.Link(src, dst); err != nil {
			a, e := os.Lstat(src)
			b, f := os.Lstat(dst)
			if !os.IsExist(err) || e != nil || f != nil || !os.SameFile(a, b) {
				return errors.New("conflicting enrollment request")
			}
		}
	}
	return nil
}

// Cleanup touches only the verified hard links. Leave unknown files alone.
func cleanStage(dir, pending string) error {
	for _, name := range []string{"id_ed25519", "public.json"} {
		path := filepath.Join(pending, name)
		a, err := os.Lstat(path)
		if os.IsNotExist(err) {
			continue
		}
		b, e := os.Lstat(filepath.Join(dir, name))
		if err != nil || e != nil || !os.SameFile(a, b) {
			return errors.New("unexpected staged identity")
		}
		if err := os.Remove(path); err != nil {
			return err
		}
	}
	return os.Remove(pending)
}

func prepareWithStore(ctx context.Context, dir string, store func(Config, context.Context, ed25519.PrivateKey) error) (string, error) {
	if runtime.GOOS != "darwin" {
		return "", errors.New("macOS Keychain required")
	}
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return "", err
	}
	lock, err := enrollmentLock(dir)
	if err != nil {
		return "", err
	}
	defer lock.Close()
	if err = unassigned(dir); err != nil {
		return "", err
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	if len(entries) == 0 || (len(entries) == 1 && entries[0].Name() == discoveryFile && entries[0].Type().IsRegular()) {
		if err = stageRequest(ctx, dir, store); err != nil {
			return "", err
		}
	}
	pending := filepath.Join(dir, "request.pending")
	path := filepath.Join(dir, "public.json")
	source := dir
	err = securePath(pending, true)
	staged := err == nil
	if err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if _, e := os.Lstat(path); staged && os.IsNotExist(e) {
		source = pending
	}
	_, key, err := requestKey(ctx, source, filepath.Join(source, "public.json"))
	clear(key)
	if err != nil {
		return "", fmt.Errorf("cannot verify local enrollment, existing files retained: %w", err)
	}
	if source == pending {
		if err = publishRequest(dir, pending); err != nil {
			return "", err
		}
	}
	if staged {
		if err = cleanStage(dir, pending); err != nil {
			return "", err
		}
	}
	return "Share only " + path + " with the workstation operator through the approved channel. Verify the returned file and run miso login --config <file>. No machine has been started.", nil
}

func verifyControllerPin(serverCA string) error {
	block, rest := pem.Decode([]byte(serverCA))
	if block == nil || block.Type != "CERTIFICATE" || len(rest) != 0 || string(pem.EncodeToMemory(block)) != serverCA {
		return errors.New("expected a single pinned controller certificate")
	}
	peer, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !peer.BasicConstraintsValid || peer.IsCA || peer.PublicKeyAlgorithm != x509.Ed25519 || len(peer.DNSNames) != 1 || peer.DNSNames[0] != serverName ||
		peer.CheckSignature(peer.SignatureAlgorithm, peer.RawTBSCertificate, peer.Signature) != nil {
		return errors.New("invalid pinned controller identity")
	}
	return nil
}

func activateRequest(ctx context.Context, dir string, raw []byte, verify func(context.Context, Config, ed25519.PrivateKey) error) (Config, error) {
	lock, err := enrollmentLock(dir)
	if err != nil {
		return Config{}, err
	}
	defer lock.Close()
	if err = unassigned(dir); err != nil {
		return Config{}, err
	}
	c, err := parseConfig(raw)
	if err != nil {
		return Config{}, err
	}
	req, key, err := requestKey(ctx, dir, filepath.Join(dir, "public.json"))
	if err != nil {
		return Config{}, err
	}
	defer clear(key)
	if c.DeviceAccount || req.Certificate != c.ClientCert || c.HostKey == req.SSH {
		return Config{}, errors.New("assignment does not match this pending device")
	}
	c.DeviceAccount = true
	if err := verifyControllerPin(c.ServerCA); err != nil {
		return Config{}, err
	}
	for _, name := range []string{"request.pending", "renewal.json", "device.seed", "ssh-config", c.Alias() + ".conf", c.Alias() + ".known_hosts"} {
		if _, err := os.Lstat(filepath.Join(dir, name)); !errors.Is(err, os.ErrNotExist) {
			return Config{}, errors.New("existing enrollment files conflict with requested activation")
		}
	}
	if err = verify(ctx, c, key); err != nil {
		return Config{}, fmt.Errorf("assignment unconfirmed, original request retained: %w", err)
	}
	if err = writePrivateJSON(filepath.Join(dir, "config.json"), c, os.Link); err != nil {
		return Config{}, err
	}
	return c, nil
}

// Import only an operator-verified handoff. Avoid shared paths and reject
// files that could be changed by another account on this Mac.
func importAssignment(ctx context.Context, dir, path string) error {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 || info.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) || info.Size() > 16384 {
		return errors.New("expected a local, user-owned operator configuration")
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	checked, err := f.Stat()
	if err != nil || !os.SameFile(info, checked) {
		return errors.New("operator configuration changed")
	}
	raw, err := io.ReadAll(io.LimitReader(f, 16385))
	if err != nil || len(raw) > 16384 {
		return errors.New("cannot read operator configuration")
	}
	return finishAssignment(ctx, dir, raw, false)
}

func finishAssignment(ctx context.Context, dir string, raw []byte, interactive bool) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	c, err := activateRequest(ctx, dir, raw, verifyRenewal)
	if err != nil {
		return err
	}
	if err := profile(c, dir, exe); err != nil {
		return fmt.Errorf("assignment verified, retry miso login to write SSH settings: %w", err)
	}
	fmt.Println("Verified", c.Alias()+". Run miso ssh to connect.")
	setupAlias(c, dir, interactive)
	return nil
}
