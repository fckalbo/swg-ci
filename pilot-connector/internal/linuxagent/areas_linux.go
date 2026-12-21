//go:build linux

package linuxagent

import (
	"context"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ca"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/installmanifest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
)

// W7-LINUX L7 (merge wiring, L1 report §3.3): `amastan-agent uninstall` (prerm, on apt remove and
// purge, service stopped) undoes the trust area, then the network area, then the install
// manifest's own entries; postrm purge then removes the state. Trust first (CTO order): both
// areas edit /etc/firefox*/policies/policies.json by key, so either order is safe for that file.
func init() {
	RegisterAreaUninstall("trust", func(ctx context.Context) (installmanifest.Report, error) {
		r := ca.PurgeTrust(ctx)
		return installmanifest.Report{Removed: r.Removed, Left: r.Left, Failed: r.Failed}, nil
	})
	RegisterAreaUninstall("network", func(ctx context.Context) (installmanifest.Report, error) {
		r, err := linuxpolicy.System().Uninstall(ctx)
		return installmanifest.Report{Removed: r.Removed, Left: r.Left}, err
	})
}
