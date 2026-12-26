// Package cli runs Miso for both standalone and organization-managed installs.
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/probelabs/miso/internal/client"
	"github.com/probelabs/miso/internal/deployment"
)

// Main runs the normal command line and exits on errors. A distributor can
// supply an embedded public enrollment JSON document for first setup only.
// Pass an empty string to use the system administrator's enrollment file.
// Never source this value from arguments, environment or the working tree.
func Main(publicEnrollment string) {
	ctx := context.Background()
	var err error
	if filepath.Base(os.Args[0]) == deployment.GuestName {
		// Keep installed PAM, sleep hooks and old supervisor commands compatible.
		err = host(ctx, "guest", os.Args[1:])
	} else {
		err = client.Launch(ctx, os.Args[1:], publicEnrollment, host)
	}
	if err != nil {
		var exited *exec.ExitError
		if errors.As(err, &exited) && exited.ExitCode() > 0 {
			os.Exit(exited.ExitCode())
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
