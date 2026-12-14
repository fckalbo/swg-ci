package stackenv

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

const goblinCommunityMaxSessions = 10

// GoblinConfigDir is under the install root (sidecar hop-token mount).
func GoblinConfigDir(installRoot string) string {
	if strings.TrimSpace(installRoot) == "" {
		installRoot = InstallRoot()
	}
	return filepath.Join(installRoot, "config", "goblin")
}

// CapGoblinMaxSessions clamps licence/SKU hints to the Community product cap (≤10).
func CapGoblinMaxSessions(hints ...string) int {
	capVal := goblinCommunityMaxSessions
	best := 0
	for _, raw := range hints {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 {
			continue
		}
		if best == 0 || n < best {
			best = n
		}
	}
	if best == 0 {
		best = capVal
	}
	if best > capVal {
		best = capVal
	}
	return best
}

// PrepareGoblinApplianceForSetup writes bootstrap secrets (crypto/rand), renders appliance.env,
// and merges compose-required keys into vars (tests and disposable-VM validate).
func PrepareGoblinApplianceForSetup(installRoot, mgmtIP, dataIP string, vars SecretVars) error {
	if vars == nil {
		return fmt.Errorf("goblin: nil vars")
	}
	dataIP = strings.TrimSpace(dataIP)
	mgmtIP = strings.TrimSpace(mgmtIP)
	if dataIP == "" || mgmtIP == "" {
		return fmt.Errorf("goblin: SWG_MGMT_IP and SWG_DATA_IP required")
	}
	vars["SWG_DATA_IP"] = dataIP
	vars["SWG_MGMT_IP"] = mgmtIP
	gobDir := GoblinConfigDir(installRoot)
	fwDir := filepath.Join(installRoot, "run", "goblin-fw")
	if err := os.MkdirAll(fwDir, 0o755); err != nil {
		return err
	}
	if err := ensureGoblinBootstrapSecrets(gobDir); err != nil {
		return err
	}
	if err := runRenderApplianceEnv(installRoot, dataIP, mgmtIP); err != nil {
		return err
	}
	applianceEnv, err := resolveGoblinApplianceEnvPath(installRoot)
	if err != nil {
		return err
	}
	if err := mergeDotenvFileInto(applianceEnv, vars); err != nil {
		return err
	}
	vars["GOBLIN_ENV_FILE"] = applianceEnv
	setIfEmpty(vars, "GOBLIN_TLS_CERT_HOST", filepath.Join(gobDir, "tls.crt"))
	setIfEmpty(vars, "GOBLIN_TLS_KEY_HOST", filepath.Join(gobDir, "tls.key"))
	setIfEmpty(vars, "GOBLIN_TURN_SECRET_FILE_HOST", filepath.Join(gobDir, "turn.secret"))
	setIfEmpty(vars, "GOBLIN_FIREWALL_HOST_DIR_HOST", fwDir)
	setIfEmpty(vars, "GOBLIN_INSTANCE_ID", "goblin-appliance-01")
	// Container paths (sidecar hop client reads mounted /config/goblin).
	vars["GOBLIN_HOP_TOKEN_FILE"] = "/config/goblin/hop-token"
	vars["GOBLIN_HOP_CA_FILE"] = "/config/goblin/hop-ca.crt"
	vars["RBI_ENGINE"] = "goblin"
	vars["GOBLIN_HOP_URL"] = firstNonEmptyEnv(vars["GOBLIN_HOP_URL"], "https://goblin-control:8443")
	max := effectiveGoblinSeatCap(vars)
	if max < 1 {
		return fmt.Errorf("goblin: host RAM cannot support RBI sessions (GOBLIN_MAX_SESSIONS=%q); community needs ~37 GiB for 10 seats or disable mod-rbi",
			strings.TrimSpace(vars["GOBLIN_MAX_SESSIONS"]))
	}
	vars["GOBLIN_MAX_SESSIONS"] = strconv.Itoa(max)
	vars["GOBLIN_LICENCE_MAX_SESSIONS"] = strconv.Itoa(max)
	vars["RBI_MAX_SESSIONS"] = strconv.Itoa(max)
	return nil
}

// EffectiveGoblinSeatCap is the remote-browser seat count the appliance runs with:
// the rendered RAM-derived GOBLIN_MAX_SESSIONS, capped by the licence/pack cap.
func EffectiveGoblinSeatCap(vars SecretVars) int {
	return effectiveGoblinSeatCap(vars)
}

func effectiveGoblinSeatCap(vars SecretVars) int {
	rendered := strings.TrimSpace(vars["GOBLIN_MAX_SESSIONS"])
	if rendered != "" {
		n, err := strconv.Atoi(rendered)
		if err != nil {
			return 0
		}
		if n < 1 {
			return 0
		}
		cap := n
		if cap > goblinCommunityMaxSessions {
			cap = goblinCommunityMaxSessions
		}
		lic := CapGoblinMaxSessions(vars["GOBLIN_LICENCE_MAX_SESSIONS"], vars["RBI_MAX_SESSIONS"])
		if lic > 0 && lic < cap {
			cap = lic
		}
		return cap
	}
	return CapGoblinMaxSessions(vars["GOBLIN_LICENCE_MAX_SESSIONS"], vars["RBI_MAX_SESSIONS"])
}

func ensureGoblinBootstrapSecrets(gobDir string) error {
	if err := os.MkdirAll(gobDir, 0o700); err != nil {
		return err
	}
	type spec struct {
		path   string
		nbytes int
		mode   os.FileMode
	}
	for _, s := range []spec{
		{filepath.Join(gobDir, "hop-token"), 24, 0o600},
		{filepath.Join(gobDir, "turn.secret"), 24, 0o640},
		{filepath.Join(gobDir, "operator.token"), 24, 0o600},
		{filepath.Join(gobDir, "owner.key"), 32, 0o600},
	} {
		if err := writeRandomHexFileIfEmpty(s.path, s.nbytes, s.mode); err != nil {
			return err
		}
	}
	return nil
}

func writeRandomHexFileIfEmpty(path string, nbytes int, mode os.FileMode) error {
	if st, err := os.Stat(path); err == nil && st.Size() > 0 {
		return nil
	} else if err != nil && !os.IsNotExist(err) {
		return err
	}
	b := make([]byte, nbytes)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	payload := hex.EncodeToString(b) + "\n"
	if err := os.WriteFile(path, []byte(payload), mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

func runRenderApplianceEnv(installRoot, dataIP, mgmtIP string) error {
	script := filepath.Join(installRoot, "scripts", "goblin", "render-appliance-env.sh")
	if _, err := os.Stat(script); err != nil {
		return fmt.Errorf("goblin: missing %s", script)
	}
	cmd := exec.Command("bash", script) //nolint:gosec
	cmd.Dir = installRoot
	env := append(os.Environ(),
		"SWG_DATA_IP="+dataIP,
		"SWG_MGMT_IP="+mgmtIP,
	)
	if diskencrypt.TestOverridesActive() || filepath.Clean(installRoot) != filepath.Clean(DefaultProductInstallRoot) {
		env = append(env, "GOBLIN_FIXTURE_GATEWAY_RESERVE_MIB=4096")
	}
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("goblin render: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

func resolveGoblinApplianceEnvPath(installRoot string) (string, error) {
	candidates := []string{
		filepath.Join(GoblinProductionDir, "appliance.env"),
		"/etc/goblin/appliance.env",
		filepath.Join(GoblinConfigDir(installRoot), "appliance.env"),
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && st.Size() > 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("goblin: appliance.env not found after render")
}

func firstNonEmptyEnv(v, def string) string {
	if strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return def
}

func mergeDotenvFileInto(path string, vars SecretVars) error {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || !strings.Contains(line, "=") {
			continue
		}
		k, v, _ := strings.Cut(line, "=")
		k = strings.TrimSpace(k)
		v = UnquoteDotenvValue(v)
		if k != "" && strings.TrimSpace(vars[k]) == "" {
			vars[k] = v
		}
	}
	return sc.Err()
}
