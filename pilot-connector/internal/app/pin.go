package app

import (
	"context"
	"errors"
	"log"
	"os"
	"path/filepath"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// installDir is where the installer copied the bundle (ca.crt, box-public-key.pem) next to the
// agent binaries.
func installDir() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	return filepath.Dir(exe)
}

// ensurePin is the upgrade path for an agent enrolled before the pin existed (F-002): when the
// new binary starts, it takes the pin from the bundle files in its install directory. It never
// replaces a pin and never pins an agent that is not enrolled (enrolment does that). Without the
// bundle key the agent stays unpinned and reports appliance_pin "missing": it refuses CA, package
// and control-address orders, and takes the unsigned sections only over HTTPS verified against its
// recorded CA file.
func ensurePin(ctx context.Context, store *identity.Store, bundleDir string) {
	id, err := store.Load(ctx)
	if err != nil || id.DeviceToken == "" {
		return
	}
	// A pin that is lost is not restored from the install folder: it stays visible (":pin_lost")
	// until the PC is re-enrolled.
	if _, err := store.LoadPin(ctx); !errors.Is(err, identity.ErrNoPin) {
		if err != nil {
			log.Printf("swg-agent appliance pin lost, every order from the appliance is refused (re-enrol from a new bundle): %v", err)
			return
		}
		// A pin saved before the record existed gets it now, so that removing it later reads as
		// lost and never as an agent that was never pinned.
		if err := store.RecordPin(ctx); err != nil {
			log.Printf("swg-agent appliance pin record not written: %v", err)
		}
		return
	}
	p, err := pin.FromBundleDir(bundleDir, pin.SourceAgentUpdate)
	if err != nil {
		log.Printf("swg-agent no appliance pin, needs agent update (CA, package and control-address orders are refused): %v", err)
		return
	}
	if err := store.SavePin(ctx, p); err != nil {
		log.Printf("swg-agent appliance pin not saved: %v", err)
		return
	}
	log.Printf("swg-agent appliance pinned from the installed bundle (box key %s)", p.BoxKeySHA256)
}
