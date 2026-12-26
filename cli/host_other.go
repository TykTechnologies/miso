//go:build !linux

package cli

import (
	"context"
	"fmt"
)

func host(_ context.Context, role string, _ []string) error {
	return fmt.Errorf("miso %s requires its provisioned Linux host", role)
}
