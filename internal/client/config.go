// Package client implements the macOS workstation launcher. Only an explicit
// open can wake a machine. Every SSH transport re-authenticates at the relay.
package client

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const serverName = "controller.internal"

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,23}$`)

type Config struct {
	Address       string `json:"address"`
	ServerCA      string `json:"server_ca_pem"`
	ClientCert    string `json:"client_cert_pem"`
	Generation    string `json:"generation"`
	Slot          string `json:"slot"`
	HostKey       string `json:"ssh_host_public_key"`
	DeviceAccount bool   `json:"device_account,omitempty"`
}

func (c Config) Alias() string { return aliasPrefix + c.Slot + "-" + c.Generation }

// Require exact, unique field names, including for an operator handoff.
func decodeFields(b []byte, allowed map[string]any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	first, err := d.Token()
	if err != nil || first != json.Delim('{') {
		return errors.New("invalid workstation configuration")
	}
	for d.More() {
		tok, err := d.Token()
		k, _ := tok.(string)
		if err != nil || allowed[k] == nil || d.Decode(allowed[k]) != nil {
			return errors.New("unexpected or duplicate workstation field")
		}
		delete(allowed, k)
	}
	end, err := d.Token()
	if err != nil || end != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return errors.New("invalid workstation configuration")
	}
	return nil
}

func controllerAddress(raw string) (netip.AddrPort, error) {
	addr, err := netip.ParseAddrPort(raw)
	if err != nil || addr.Port() != 443 || !netip.MustParsePrefix("100.64.0.0/10").Contains(addr.Addr()) {
		return netip.AddrPort{}, errors.New("expected Miso tailnet controller IPv4 address on port 443")
	}
	return addr, nil
}

func parseConfig(b []byte) (Config, error) {
	return parseAssignment(b, true)
}

func parseAssignment(b []byte, allowLocalAccount bool) (Config, error) {
	var c Config
	allowed := map[string]any{"slot": &c.Slot, "generation": &c.Generation, "server_ca_pem": &c.ServerCA, "client_cert_pem": &c.ClientCert, "address": &c.Address, "ssh_host_public_key": &c.HostKey}
	if allowLocalAccount {
		allowed["device_account"] = &c.DeviceAccount
	}
	if err := decodeFields(b, allowed); err != nil {
		return Config{}, err
	}
	if !namePattern.MatchString(c.Generation) || !namePattern.MatchString(c.Slot) {
		return Config{}, errors.New("invalid workstation configuration")
	}
	addr, err := controllerAddress(c.Address)
	if err != nil {
		return Config{}, err
	}
	c.Address = addr.String()
	// Parse the exact Ed25519 wire key. Do not copy comments or untrusted
	// known_hosts directives/options from an inventory into SSH files.
	fields := strings.Fields(c.HostKey)
	if len(fields) < 2 || fields[0] != "ssh-ed25519" || strings.ContainsAny(strings.TrimSpace(c.HostKey), "\r\n\x00") {
		return Config{}, errors.New("invalid SSH host key")
	}
	raw, err := base64.StdEncoding.DecodeString(fields[1])
	if err != nil || len(raw) != 51 || !bytes.Equal(raw[:19], []byte("\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")) {
		return Config{}, errors.New("expected one pinned Ed25519 host key")
	}
	c.HostKey = "ssh-ed25519 " + base64.StdEncoding.EncodeToString(raw)
	return c, nil
}

func securePath(path string, dir bool) error {
	st, err := os.Lstat(path)
	if err != nil {
		return err
	}
	ok := st.Mode().IsRegular()
	if dir {
		ok = st.IsDir()
	}
	if !ok || st.Mode().Perm()&0077 != 0 || st.Sys().(*syscall.Stat_t).Uid != uint32(os.Geteuid()) {
		return fmt.Errorf("expected private owner-only %s", path)
	}
	return nil
}

func clientDir() (string, error) {
	u, err := user.Current()
	if err != nil || u.Uid != strconv.Itoa(os.Geteuid()) || !filepath.IsAbs(u.HomeDir) {
		return "", errors.New("cannot resolve local account")
	}
	return filepath.Join(u.HomeDir, identityDir), nil
}

func loadConfig() (Config, string, error) {
	dir, err := clientDir()
	if err != nil {
		return Config{}, "", err
	}
	path := filepath.Join(dir, "config.json")
	for _, p := range []string{dir, path, filepath.Join(dir, "id_ed25519")} {
		if err := securePath(p, p == dir); err != nil {
			return Config{}, "", err
		}
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Config{}, "", err
	}
	c, err := parseConfig(b)
	return c, dir, err
}

func parseKey(encoded []byte) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(encoded)))
	defer clear(raw)
	if err == nil && (len(raw) == ed25519.SeedSize || len(raw) == ed25519.PrivateKeySize) {
		key := ed25519.NewKeyFromSeed(raw[:ed25519.SeedSize])
		if len(raw) == ed25519.SeedSize || key.Equal(ed25519.PrivateKey(raw)) {
			return key, nil
		}
	}
	return nil, errors.New("expected base64 Ed25519 device key on standard input")
}

func (c Config) TLS(key ed25519.PrivateKey) (*tls.Config, error) {
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM([]byte(c.ServerCA)) {
		return nil, errors.New("invalid controller trust root")
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, err
	}
	defer clear(der)
	priv := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	defer clear(priv)
	cert, err := tls.X509KeyPair([]byte(c.ClientCert), priv)
	if err != nil {
		return nil, errors.New("client certificate does not match the enrolled device key")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return nil, errors.New("device certificate invalid or expired; renew enrollment")
	}
	return &tls.Config{RootCAs: roots, ServerName: serverName, MinVersion: tls.VersionTLS13,
		NextProtos: []string{"http/1.1"}, Certificates: []tls.Certificate{cert}}, nil
}

func (c Config) account() (string, error) {
	if runtime.GOOS != "darwin" {
		return "", errors.New("macOS Keychain required")
	}
	if c.DeviceAccount {
		return deviceAccount(c.ClientCert)
	}
	if !namePattern.MatchString(c.Slot) || !namePattern.MatchString(c.Generation) {
		return "", errors.New("invalid device alias")
	}
	return accountPrefix + c.Slot + "-" + c.Generation, nil
}

func (c Config) keychainKey(ctx context.Context) (ed25519.PrivateKey, error) {
	account, err := c.account()
	if err != nil {
		return nil, err
	}
	out, err := exec.CommandContext(ctx, "/usr/bin/security", "find-generic-password", "-s", service, "-a", account, "-w").Output()
	defer clear(out)
	if err != nil {
		return nil, errors.New("device enrollment unavailable in macOS Keychain")
	}
	return parseKey(out)
}

func (c Config) installKey(ctx context.Context, r io.Reader) error {
	if runtime.GOOS != "darwin" {
		return errors.New("macOS Keychain required")
	}
	encoded, err := io.ReadAll(io.LimitReader(r, 257))
	defer clear(encoded)
	if err != nil || len(encoded) > 256 {
		return errors.New("invalid enrollment input")
	}
	key, err := parseKey(encoded)
	if err != nil {
		return err
	}
	defer clear(key)
	if _, err = c.TLS(key); err != nil {
		return err
	}
	if c.DeviceAccount {
		return errors.New("device already enrolled via Keychain")
	}
	return c.storeKey(ctx, key)
}

func (c Config) storeKey(ctx context.Context, key ed25519.PrivateKey) error {
	account, err := c.account()
	if err != nil {
		return err
	}
	// Input is canonical base64 and account names have a strict character set.
	// Do not put any secret on argv or echo security's interactive output.
	line := fmt.Sprintf("add-generic-password -s %s -a %s -w %s\n", service, account, base64.StdEncoding.EncodeToString(key[:ed25519.SeedSize]))
	cmd := exec.CommandContext(ctx, "/usr/bin/security", "-i")
	cmd.Stdin = strings.NewReader(line)
	// Never replace a working account. A retry after installation may
	// report a duplicate, so verify its exact contents in either case.
	_ = cmd.Run()
	check, err := c.keychainKey(ctx)
	defer clear(check)
	if err != nil || !key.Equal(check) {
		return errors.New("Keychain verification failed; existing device keys cannot be replaced by login")
	}
	return nil
}
