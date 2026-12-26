package cli

import (
	"context"
	"errors"

	"github.com/probelabs/miso/infra/aws/guard"
	"github.com/probelabs/miso/internal/controller"
	"github.com/probelabs/miso/internal/guest"
)

// Roles share a build, never a process, state directory or IAM identity.
func host(ctx context.Context, role string, args []string) error {
	switch role {
	case "controller":
		return controller.Serve(ctx)
	case "guest":
		return guest.Command(args)
	case "guard":
		return guard.Serve(args[2], args[4])
	}
	return errors.New("unknown service")
}
