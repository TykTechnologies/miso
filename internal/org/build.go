package org

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
)

// Build runs tests in the reviewed workspace and produces one site-specific
// executable. Archive names remain compatible with the CloudFormation bootstrap.
func Build(ctx context.Context, root string, p Profile) (map[string]string, error) {
	build := filepath.Join(root, "build")
	state := filepath.Join(root, "state")
	if _, err := os.Lstat(state); !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("expected a new workspace without state")
	}
	run := func(name string, args []string, env ...string) error {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Dir = build
		cmd.Env = append(append(os.Environ(), "GOWORK=off"), env...)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		return cmd.Run()
	}
	if err := run("bash", []string{"-n", "packaging/controller/install.sh"}); err != nil {
		return nil, err
	}
	if err := run("go", []string{"test", "-mod=readonly", "-race", "-tags", "integration", "./..."}); err != nil {
		return nil, err
	}
	tmp, err := os.MkdirTemp(root, ".build-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	binary := filepath.Join(tmp, "miso")
	if err = run("go", []string{"build", "-mod=readonly", "-trimpath", "-buildvcs=false", "-ldflags=-s -w", "-o", binary, "./cmd/miso"}, "CGO_ENABLED=0", "GOOS=linux", "GOARCH=amd64"); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		return nil, err
	}
	hashes := map[string]string{"miso": fmt.Sprintf("%x", sha256.Sum256(data))}
	for _, bundle := range []struct {
		name, entry, folder string
		files               []string
	}{
		{"controller.tgz", p.prefix() + "-controller", "packaging/controller", []string{"install.sh", "hibernation.yaml", "pilot-exchange.py", "pilot-exchange.service", "team-exchange.py", "team-exchange.service"}},
		{"guard.tar.gz", "guard", "infra/aws/guard", []string{"services.txt"}},
	} {
		name := filepath.Join(tmp, bundle.name)
		hash, err := archive(name, data, bundle.entry, filepath.Join(build, bundle.folder), bundle.files)
		if err != nil {
			return nil, err
		}
		hashes[bundle.name] = hash
	}
	// Never replace operator state, even when two builds finish at once.
	if err = os.Mkdir(state, 0700); err != nil {
		return nil, err
	}
	for _, name := range []string{"miso", "controller.tgz", "guard.tar.gz"} {
		if err = os.Link(filepath.Join(tmp, name), filepath.Join(state, name)); err != nil {
			return nil, fmt.Errorf("partial build in %s: %w", state, err)
		}
	}
	return hashes, nil
}

func archive(path string, binary []byte, entry, dir string, assets []string) (string, error) {
	out, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return "", err
	}
	defer out.Close()
	h := sha256.New()
	gz := gzip.NewWriter(io.MultiWriter(h, out))
	tarball := tar.NewWriter(gz)
	write := func(name string, data []byte, mode int64) error {
		if err := tarball.WriteHeader(&tar.Header{Name: name, Size: int64(len(data)), Mode: mode}); err != nil {
			return err
		}
		_, err := tarball.Write(data)
		return err
	}
	if err := write(entry, binary, 0755); err != nil {
		return "", err
	}
	for _, name := range assets {
		file := filepath.Join(dir, name)
		st, err := os.Lstat(file)
		if err != nil || !st.Mode().IsRegular() {
			return "", fmt.Errorf("expected regular asset %s", name)
		}
		data, err := os.ReadFile(file)
		if err != nil {
			return "", err
		}
		mode := int64(0644)
		if name == "install.sh" {
			mode = 0755
		}
		if err := write(name, data, mode); err != nil {
			return "", err
		}
	}
	if err := tarball.Close(); err != nil {
		return "", err
	}
	if err := gz.Close(); err != nil {
		return "", err
	}
	if err := out.Sync(); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}
