package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

func liveGoblinRenderEnv() error {
	if priv.SetupDonePresent() {
		return fmt.Errorf("%s", priv.ErrSetupAlreadyDone)
	}
	goblinDir := priv.PathInRoot(stackenv.GoblinProductionDir)
	if err := priv.MkdirAllRoot(stackenv.GoblinProductionDir, 0o700); err != nil {
		return err
	}
	install := stackenv.InstallRoot()
	script := filepath.Join(install, "scripts/goblin/render-appliance-env.sh")
	if _, err := os.Stat(script); err != nil {
		return fmt.Errorf("goblin render script missing: %w", err)
	}
	cmd := priv.Command("bash", script, "--out", goblinDir)
	cmd.Dir = install
	cmd.Env = os.Environ()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("render-appliance-env: %w: %s", err, strings.TrimSpace(string(out)))
	}
	if err := stackenv.MergeGoblinHostPathsIntoDotenv(stackenv.DotEnvPath(), goblinDir); err != nil {
		return err
	}
	return stackenv.PublishGoblinHopSecrets(goblinDir, install)
}

func liveGoblinInstallFirewall() error {
	if priv.SetupDonePresent() {
		return fmt.Errorf("%s", priv.ErrSetupAlreadyDone)
	}
	install := stackenv.InstallRoot()
	script := filepath.Join(install, "scripts/goblin/install-host-firewall.sh")
	if _, err := os.Stat(script); err != nil {
		return fmt.Errorf("goblin firewall script missing: %w", err)
	}
	cmd := priv.Command("bash", script)
	cmd.Dir = install
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("install-host-firewall: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
