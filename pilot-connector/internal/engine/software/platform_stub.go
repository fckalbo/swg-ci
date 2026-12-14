//go:build !windows

package software

import (
	"context"
	"fmt"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

func platformSoftwareHooks() (
	inventory func() ([]domain.InstalledBrowser, error),
	runMSI func(ctx context.Context, path string) error,
) {
	return func() ([]domain.InstalledBrowser, error) { return nil, nil },
		func(ctx context.Context, path string) error {
			_ = ctx
			_ = path
			return fmt.Errorf("silent MSI install is Windows-only")
		}
}
