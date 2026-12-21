//go:build linux

package linuxagent

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/installmanifest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// uninstallSystem runs nft, update-ca-certificates and dconf for the undo (tests fake it).
var uninstallSystem installmanifest.System = installmanifest.OS{}

// IncompleteMarker, in the state directory, says the last uninstall could not remove everything:
// the package's postrm purge then keeps the state directory, where the ledgers are.
const IncompleteMarker = "uninstall-incomplete"

// AreaUninstall undoes what one area recorded in its own ledger in the state directory (network:
// linuxpolicy.System().Uninstall, trust: ca.PurgeTrust) and returns its lists.
type AreaUninstall func(ctx context.Context) (installmanifest.Report, error)

var areas struct {
	sync.Mutex
	list []namedArea
}

type namedArea struct {
	name string
	run  AreaUninstall
}

// RegisterAreaUninstall adds an area's undo to `amastan-agent uninstall`, in registration order,
// before the install manifest's own entries. Called from an init in the area's wiring.
func RegisterAreaUninstall(name string, run AreaUninstall) {
	areas.Lock()
	defer areas.Unlock()
	areas.list = append(areas.list, namedArea{name: name, run: run})
}

func registeredAreas() []namedArea {
	areas.Lock()
	defer areas.Unlock()
	return append([]namedArea(nil), areas.list...)
}

// cmdUninstall undoes what the agent added (each area's ledger, then the install manifest) on apt
// remove and purge (prerm, service stopped), and prints the lists as the Windows uninstaller does.
// The enrolment state stays (apt purge removes it, as Uninstall-SWG-Agent.ps1 keeps it without
// -PurgeState). Exit 1 when something could not be removed; the prerm never fails the removal
// because of it, and the purge keeps the state directory (IncompleteMarker).
func cmdUninstall(stdout io.Writer) int {
	ctx := context.Background()
	var rep installmanifest.Report
	for _, a := range registeredAreas() {
		r, err := a.run(ctx)
		rep.Removed = append(rep.Removed, r.Removed...)
		rep.Left = append(rep.Left, r.Left...)
		rep.Failed = append(rep.Failed, r.Failed...)
		if err != nil {
			rep.Failed = append(rep.Failed, fmt.Sprintf("%s: %v", a.name, err))
		}
	}
	m := installmanifest.Undo(ctx, installmanifest.Dir(), uninstallSystem)
	rep.Removed = append(rep.Removed, m.Removed...)
	rep.Left = append(rep.Left, m.Left...)
	rep.Failed = append(rep.Failed, m.Failed...)

	marker := filepath.Join(state.Dir(), IncompleteMarker)
	if len(rep.Failed) > 0 {
		if err := state.WriteAtomic(marker, []byte("the last uninstall could not remove everything\n"), 0o600); err != nil {
			rep.Failed = append(rep.Failed, fmt.Sprintf("%s: %v", marker, err))
		}
		rep.Left = append(rep.Left, state.Dir()+" (enrolment state, device token and the ledgers of what could not be removed; apt purge keeps it)")
	} else {
		_ = os.Remove(marker)
		rep.Left = append(rep.Left, state.Dir()+" (enrolment state and device token; apt purge removes it)")
	}
	rep.Print(stdout)
	if len(rep.Failed) > 0 {
		return 1
	}
	return 0
}
