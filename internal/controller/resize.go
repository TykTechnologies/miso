package controller

import (
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// A request records intent for operator review. Only the configured seat
// determines the current size, owner and instance used for cloud operations.
type resizeRecord struct {
	Slot          string    `json:"slot"`
	Generation    string    `json:"generation"`
	Owner         string    `json:"owner"`
	Instance      string    `json:"instance"`
	CurrentSize   string    `json:"current_size"`
	RequestedSize string    `json:"requested_size"`
	RequestedAt   time.Time `json:"requested_at"`
}

func (m *machine) resizePath(dir string) string {
	return filepath.Join(dir, m.Slot+"-"+m.Generation+".request")
}

// Allow one sampling interval for a clock correction without resetting request age.
const resizeClockSkew = time.Minute

// Read under the seat gate so operator removal is reflected on the next poll.
// The old one-line format has no assignment binding and cannot be attributed.
func (m *machine) pendingResize(dir string) resizeRecord {
	path := m.resizePath(dir)
	// A malformed state entry (including a symlink or pipe) must never
	// redirect or stall a status request while the gate is held.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return resizeRecord{}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 1024 {
		return resizeRecord{}
	}
	var r resizeRecord
	d := json.NewDecoder(io.LimitReader(f, 1025))
	d.DisallowUnknownFields()
	if d.Decode(&r) != nil || d.Decode(new(any)) != io.EOF ||
		r.Slot != m.Slot || r.Generation != m.Generation || r.Owner != m.Owner || r.Instance != m.Instance ||
		r.CurrentSize != m.Size || r.RequestedSize == m.Size || sizes[r.RequestedSize] == "" ||
		r.RequestedAt.IsZero() || r.RequestedAt.After(time.Now().Add(resizeClockSkew)) || r.RequestedAt.Location() != time.UTC {
		return resizeRecord{}
	}
	return r
}

// Called under the per-machine gate. Retrying the same request preserves its
// original timestamp. Selecting the provisioned size withdraws the request.
func (s *Service) requestChange(m *machine, size string) (resizeRecord, error) {
	path := m.resizePath(s.dir)
	dir, err := os.Open(s.dir)
	if err != nil {
		return resizeRecord{}, err
	}
	defer dir.Close()
	if size == m.Size {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return resizeRecord{}, err
		}
		return resizeRecord{}, dir.Sync()
	}
	if old := m.pendingResize(s.dir); old.RequestedSize == size {
		return old, dir.Sync()
	}
	change := resizeRecord{
		Slot: m.Slot, Generation: m.Generation, Owner: m.Owner, Instance: m.Instance,
		CurrentSize: m.Size, RequestedSize: size, RequestedAt: time.Now().UTC(),
	}
	return change, writeRecord(dir, path, change)
}

// The caller holds the seat lock. Publish only a complete, durable record.
func writeRecord(dir *os.File, path string, value any) error {
	f, err := os.CreateTemp(dir.Name(), ".record-")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if err = json.NewEncoder(f).Encode(value); err == nil {
		err = f.Sync()
	}
	if e := f.Close(); err == nil {
		err = e
	}
	if err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		return err
	}
	return dir.Sync()
}
