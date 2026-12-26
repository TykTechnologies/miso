package client

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// A ProxyCommand's stdin and stdout belong exclusively to OpenSSH. Never read
// an SSH identification string or an editor's pipe as an answer.
func confirmSSHStart() error {
	unavailable := errors.New("SSH wake needs a foreground terminal. Run miso open --wait first")
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return unavailable
	}
	defer tty.Close()
	group, err := unix.IoctlGetInt(int(tty.Fd()), unix.TIOCGPGRP)
	if err != nil || group != syscall.Getpgrp() {
		return unavailable
	}
	if _, err = fmt.Fprint(tty, "Miso: wake your sleeping VM and start compute billing? Type yes to continue: "); err != nil {
		return err
	}
	if confirmAnswer(tty, "yes") != nil {
		return errors.New("SSH wake declined")
	}
	return nil
}

// A 409 from the relay is returned before any SSH bytes are forwarded. Never
// replay a command after an upgrade, EOF, authorization or transport error.
func (c *Client) proxyWithWake(ctx context.Context, dir string, src io.Reader, dst io.Writer, mode string, ask func() error) error {
	err := c.Proxy(ctx, src, dst)
	if !errors.Is(err, ErrBusy) {
		return err
	}
	if mode == "never" {
		return fmt.Errorf("%w. SSH auto-wake disabled, use miso open --wait", err)
	}
	if err := c.awaitSSH(ctx, dir, mode, ask); err != nil {
		return err
	}
	return c.Proxy(ctx, src, dst)
}

func (c *Client) awaitSSH(ctx context.Context, dir, mode string, ask func() error) error {
	ctx, cancel := context.WithTimeout(ctx, 9*time.Minute)
	defer cancel()
	// One wake per Mac at a time. Release the directory lock before serving
	// any SSH stream. The controller serializes starts across clients too.
	for {
		lock, err := enrollmentLock(dir)
		if err == nil {
			defer lock.Close()
			break
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
	// Recheck under the lock. Busy can also mean a draining or unavailable
	// guest. Only an authenticated, stopped assignment may trigger a start.
	for {
		r, err := c.Do(ctx, "status", Request{})
		if err != nil {
			return err
		}
		switch r.Power {
		case "running":
			if r.Guest.State != "ready" {
				return ErrBusy
			}
			return nil
		case "pending":
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(time.Second):
			}
		case "stopped":
			switch mode {
			case "ask":
				if err := ask(); err != nil {
					return err
				}
			case "always":
			default:
				return errors.New("invalid SSH wake mode")
			}
			fmt.Fprintln(os.Stderr, "Miso: waking your VM. Waiting for SSH…")
			ready, err := c.Open(ctx)
			if err == nil {
				warnRecovery(os.Stderr, ready)
			}
			return err
		default:
			return ErrBusy
		}
	}
}
