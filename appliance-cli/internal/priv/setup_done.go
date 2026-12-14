package priv

import (
	"os"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// SetupDonePresent is true when first-boot setup has finished (blocks setup-only priv verbs).
func SetupDonePresent() bool {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_SETUP_DONE"); ok && p != "" {
		_, err := os.Stat(p)
		return err == nil
	}
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_PRIV_LIVE_ROOT"); ok && p != "" {
		_, err := os.Stat(PathInRoot("/etc/amastan/setup.done"))
		return err == nil
	}
	_, err := os.Stat("/etc/amastan/setup.done")
	return err == nil
}

// ErrSetupAlreadyDone is returned when setup-only priv verbs run after setup.done exists.
const ErrSetupAlreadyDone = "setup already complete; refusing first-boot verb"
