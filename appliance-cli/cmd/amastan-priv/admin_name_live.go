package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// liveAdminNameSet changes the Admin UI name after Setup: it writes
// SWG_ADMIN_FQDN to runtime.env (amastan-stack.service EnvironmentFile, so it
// wins over .env) and to the stack .env, then restarts amastan-stack.service.
// That re-runs `compose up -d`, which recreates only the services whose settings
// name the Admin UI (admin-ui, keycloak, keycloak-init, sidecars, grafana,
// cert-rotator). On start the cert-rotator sees that the Admin UI certificate
// does not name the new host and issues one that does; keycloak-init re-runs
// and allows the new address as a login redirect. "-" removes the name: the
// Admin UI then answers on the management IP, which every certificate names.
func liveAdminNameSet(arg string) error {
	if !priv.SetupDonePresent() {
		return fmt.Errorf("Setup is not complete: set the Admin UI name in Setup")
	}
	name := ""
	if arg != priv.AdminNameClear {
		name = stackenv.NormalizeAdminName(arg)
	}
	dotenv := stackenv.DotEnvPath()
	if _, err := os.Stat(dotenv); err != nil {
		return fmt.Errorf("stack settings missing: %w", err)
	}
	if err := liveRuntimeSet(stackenv.AdminNameKey + "=" + name); err != nil {
		return fmt.Errorf("save the name: %w", err)
	}
	if err := stackenv.SetDotenvKey(dotenv, stackenv.AdminNameKey, name); err != nil {
		return fmt.Errorf("save the name: %w", err)
	}
	restart := restartStack
	if priv.LiveRoot() != "/" {
		restart = testStackRestarter
	}
	if restart != nil {
		if err := restart(); err != nil {
			return fmt.Errorf("name saved, but the restart failed: %w", err)
		}
	}
	return nil
}

// testStackRestarter replaces systemctl under a test live root (tests only).
var testStackRestarter func() error

func restartStack() error {
	priv.ResetFailedBeforeDeliberateStackRestart()
	out, err := priv.Command(priv.BinSystemctl, "restart", "amastan-stack.service").CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl restart amastan-stack.service: %w: %s%s", err, strings.TrimSpace(string(out)), stackJournalTail())
	}
	if err := priv.Command(priv.BinSystemctl, "is-active", "amastan-stack.service").Run(); err != nil {
		return fmt.Errorf("amastan-stack.service not active after restart%s", stackJournalTail())
	}
	return nil
}
