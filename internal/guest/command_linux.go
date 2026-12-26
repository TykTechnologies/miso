package guest

import (
	"errors"
	"os"

	"github.com/probelabs/miso/internal/deployment"
)

// Command also accepts the existing PAM, sleep and job supervisor hooks.
func Command(a []string) error {
	if len(a) == 1 && a[0] == "serve" {
		return Serve()
	}
	if len(a) == 1 && a[0] == "pam" && os.Getenv("PAM_TYPE") == "account" && os.Getenv("PAM_USER") == "dev" && os.Getenv("PAM_SERVICE") == "sshd" {
		return Local("account", os.Getenv("PAM_RHOST"))
	}
	if len(a) == 2 && a[0] == "sleep-hook" && (a[1] == "pre" || a[1] == "post") {
		return Local(a[1], "")
	}
	if len(a) == 3 && a[0] == "recover" && a[1] == "--confirmed-running" {
		return Local("recover", a[2])
	}
	if len(a) == 3 && a[0] == "rearm" && a[1] == "--confirmed-healthy" {
		return Local("rearm", a[2])
	}
	if len(a) > 1 && a[0] == "run" {
		if a[1] == "--" {
			a = a[1:]
		}
		return Run(a[1:])
	}
	if len(a) > 1 && a[0] == "supervise" {
		return Supervise(a[1:])
	}
	return errors.New("usage: " + deployment.GuestName + " serve | run -- COMMAND [ARG...] | recover --confirmed-running INSTANCE_ID | rearm --confirmed-healthy INSTANCE_ID")
}
