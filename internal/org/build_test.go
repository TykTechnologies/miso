package org

import (
	"archive/tar"
	"compress/gzip"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestRoleArchive(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "guard.tar.gz")
	asset := filepath.Join(dir, "services.txt")
	if err := os.WriteFile(asset, []byte("allow"), 0600); err != nil {
		t.Fatal(err)
	}
	create := func(p string) (string, error) {
		return archive(p, []byte("miso"), "guard", dir, []string{"services.txt"})
	}
	sum, err := create(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = create(path); err == nil {
		t.Fatal("overwrote existing file")
	}
	if next, err := create(path + "2"); err != nil || next != sum {
		t.Fatal("non-deterministic archive", err)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	z, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	defer z.Close()
	tr := tar.NewReader(z)
	for _, file := range []struct {
		name, body string
		mode       int64
	}{{"guard", "miso", 0755}, {"services.txt", "allow", 0644}} {
		h, err := tr.Next()
		if err != nil || h.Name != file.name || h.Mode != file.mode {
			t.Fatal(h, err)
		}
		b, err := io.ReadAll(tr)
		if err != nil || string(b) != file.body {
			t.Fatal(err)
		}
	}
	if _, err = tr.Next(); err != io.EOF {
		t.Fatal(err)
	}
	if err = os.Remove(asset); err != nil {
		t.Fatal(err)
	}
	if err = os.Symlink(path, asset); err != nil {
		t.Fatal(err)
	}
	if _, err = create(path + "3"); err == nil {
		t.Fatal("accepted symlink")
	}
}
