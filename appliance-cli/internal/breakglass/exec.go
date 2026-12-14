package breakglass

import (
	"os"
	"os/exec"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

const (
	binSystemctl  = "/usr/bin/systemctl"
	binLoginctl   = "/usr/bin/loginctl"
	binPkill      = "/usr/bin/pkill"
	binJournalctl = "/usr/bin/journalctl"
	binSshd       = "/usr/sbin/sshd"
)

func resolveSystemctl() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_SYSTEMCTL"); ok && p != "" {
		return p
	}
	return binSystemctl
}

func resolveLoginctl() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_LOGINCTL"); ok && p != "" {
		return p
	}
	return binLoginctl
}

func resolvePkill() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_PKILL"); ok && p != "" {
		return p
	}
	return binPkill
}

func resolveJournalctl() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_JOURNALCTL"); ok && p != "" {
		return p
	}
	return binJournalctl
}

func resolveSshd() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_SSHD"); ok && p != "" {
		return p
	}
	return binSshd
}

// SanitizeProcessEnv clears the process environment to a minimal fixed set (root tools must not trust PATH).
func SanitizeProcessEnv() {
	snapshot := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, ok := cutEnv(kv)
		if !ok {
			continue
		}
		if keepProcessEnvKey(k) {
			snapshot[k] = v
		}
	}
	os.Clearenv()
	for k, v := range snapshot {
		_ = os.Setenv(k, v)
	}
	_ = os.Setenv("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
}

func cutEnv(kv string) (string, string, bool) {
	for i := 0; i < len(kv); i++ {
		if kv[i] == '=' {
			return kv[:i], kv[i+1:], true
		}
	}
	return "", "", false
}

func keepProcessEnvKey(k string) bool {
	switch k {
	case "HOME", "USER", "LOGNAME", "SHELL", "LANG", "LC_ALL", "LC_CTYPE", "TZ":
		return true
	}
	if diskencrypt.TestOverridesActive() {
		if len(k) >= len("AMASTAN_BREAKGLASS_") && k[:len("AMASTAN_BREAKGLASS_")] == "AMASTAN_BREAKGLASS_" {
			return true
		}
		if len(k) >= len("AMASTAN_") && k[:len("AMASTAN_")] == "AMASTAN_" {
			return true
		}
	}
	return false
}

func fixedExecEnv() []string {
	return []string{
		"PATH=/usr/bin:/bin:/usr/sbin:/sbin",
		"LANG=C.UTF-8",
	}
}

func execFixed(path string, args ...string) *exec.Cmd {
	cmd := exec.Command(path, args...)
	cmd.Env = fixedExecEnv()
	return cmd
}
