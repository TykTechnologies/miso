// Package cli runs Miso for both standalone and organization-managed installs.
package cli

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/TykTechnologies/miso/internal/client"
)

// Main runs the normal command line and exits on errors. A distributor can
// supply an embedded public enrollment JSON document for first setup only.
// Pass an empty string to use the system administrator's enrollment file.
// Never source this value from arguments, environment or the working tree.
func Main(publicEnrollment string) {
	if err := client.Launch(context.Background(), os.Args[1:], publicEnrollment); err != nil {
		var exited *exec.ExitError
		if errors.As(err, &exited) && exited.ExitCode() > 0 {
			os.Exit(exited.ExitCode())
		}
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
