package guest

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"

	"github.com/TykTechnologies/miso/internal/deployment"
)

const (
	configDir = "/etc/" + deployment.GuestName
	statePath = "/var/lib/" + deployment.GuestName + "/state.json"
	localPath = "/run/" + deployment.GuestName + "/control.sock"
)

func parseConfig(data []byte) (Config, error) {
	c := Config{NetworkCIDR: deployment.PrimaryNetwork + ".0/24", IdleSeconds: 1800, GraceSeconds: 300}
	d := json.NewDecoder(bytes.NewReader(data))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF ||
		!regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`).MatchString(c.Generation) ||
		!regexp.MustCompile(`^i-[0-9a-f]{17}$`).MatchString(c.InstanceID) ||
		!regexp.MustCompile(`^[a-z]{2}-[a-z]+-[0-9]+$`).MatchString(c.Region) ||
		!privatePair(c) ||
		c.IdleSeconds < 30 || c.IdleSeconds > 86400 || c.GraceSeconds < 5 || c.GraceSeconds > 3600 {
		return Config{}, errors.New("invalid guest config or limits")
	}
	return c, nil
}

func readState(path string) (*record, error) {
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r record
	if err = json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

func saveState(path string, r record) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".state-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	err = json.NewEncoder(f).Encode(r)
	if err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	if err = os.Rename(f.Name(), path); err != nil {
		return err
	}
	parent, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer parent.Close()
	return parent.Sync()
}

func privatePair(c Config) bool {
	prefix, err := netip.ParsePrefix(c.NetworkCIDR)
	if err != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() || prefix.Bits() < 24 || prefix.Bits() > 30 || prefix != prefix.Masked() {
		return false
	}
	guest, err := netip.ParseAddr(c.ListenIP)
	if err != nil || !prefix.Contains(guest) {
		return false
	}
	peer, err := netip.ParseAddr(c.ControllerIP)
	return err == nil && prefix.Contains(peer) && peer != guest
}
