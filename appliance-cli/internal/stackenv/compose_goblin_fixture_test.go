package stackenv

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// mergeGoblinFixtureEnv runs render-appliance-env.sh --fixture for tests only (never Setup apply).
func mergeGoblinFixtureEnv(installRoot string, vars SecretVars) error {
	pack := strings.TrimSpace(vars["SWG_PACK"])
	if pack != "community" && pack != "lite" {
		return nil
	}
	dataIP := strings.TrimSpace(vars["SWG_DATA_IP"])
	mgmtIP := strings.TrimSpace(vars["SWG_MGMT_IP"])
	if dataIP == "" || mgmtIP == "" {
		return fmt.Errorf("goblin fixture: SWG_MGMT_IP and SWG_DATA_IP required")
	}
	outDir := filepath.Join(installRoot, "run", "goblin-compose-fixture")
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return err
	}
	script := filepath.Join(installRoot, "scripts/goblin/render-appliance-env.sh")
	if _, err := os.Stat(script); err != nil {
		return nil
	}
	cmd := exec.Command("bash", script, "--fixture", "--out", outDir) //nolint:gosec
	cmd.Dir = installRoot
	cmd.Env = append(os.Environ(),
		"SWG_DATA_IP="+dataIP,
		"SWG_MGMT_IP="+mgmtIP,
	)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("goblin render fixture: %w: %s", err, strings.TrimSpace(string(out)))
	}
	applianceEnv := filepath.Join(outDir, "appliance.env")
	if err := mergeDotenvFileInto(applianceEnv, vars); err != nil {
		return err
	}
	setIfEmpty(vars, "GOBLIN_ENV_FILE", applianceEnv)
	for _, kv := range []struct{ key, rel string }{
		{"GOBLIN_TLS_CERT_HOST", "tls.crt"},
		{"GOBLIN_TLS_KEY_HOST", "tls.key"},
		{"GOBLIN_TURN_SECRET_FILE_HOST", "turn.secret"},
		{"GOBLIN_FIREWALL_HOST_DIR_HOST", "fw"},
	} {
		p := filepath.Join(outDir, kv.rel)
		if _, err := os.Stat(p); err == nil {
			setIfEmpty(vars, kv.key, p)
		}
	}
	return nil
}

func TestMergeGoblinFixtureEnvRequiresIPs(t *testing.T) {
	vars := SecretVars{"SWG_PACK": "community"}
	err := mergeGoblinFixtureEnv(t.TempDir(), vars)
	if err == nil || !strings.Contains(err.Error(), "SWG_MGMT_IP") {
		t.Fatalf("want IP requirement, got %v", err)
	}
}
