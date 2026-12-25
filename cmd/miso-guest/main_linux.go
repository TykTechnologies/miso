package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/TykTechnologies/miso/internal/deployment"
	"github.com/TykTechnologies/miso/internal/guest"
)

func run(a []string) error {
	if len(a) == 1 && a[0] == "serve" {
		return guest.Serve()
	}
	if len(a) == 1 && a[0] == "pam" && os.Getenv("PAM_TYPE") == "account" && os.Getenv("PAM_USER") == "dev" && os.Getenv("PAM_SERVICE") == "sshd" {
		return guest.Local("account", os.Getenv("PAM_RHOST"))
	}
	if len(a) == 2 && a[0] == "sleep-hook" && (a[1] == "pre" || a[1] == "post") {
		return guest.Local(a[1], "")
	}
	if len(a) == 3 && a[0] == "recover" && a[1] == "--confirmed-running" {
		return guest.Local("recover", a[2])
	}
	if len(a) == 3 && a[0] == "rearm" && a[1] == "--confirmed-healthy" {
		return guest.Local("rearm", a[2])
	}
	if len(a) > 1 && a[0] == "run" {
		if a[1] == "--" {
			a = a[1:]
		}
		return guest.Run(a[1:])
	}
	if len(a) > 1 && a[0] == "supervise" {
		return guest.Supervise(a[1:])
	}
	return errors.New("usage: " + deployment.GuestName + " serve | run -- COMMAND [ARG...] | recover --confirmed-running INSTANCE_ID | rearm --confirmed-healthy INSTANCE_ID")
}
func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
