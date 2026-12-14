package priv

import (
	"os"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// CleanExecEnv is the only environment passed to child processes from amastan-priv.
func CleanExecEnv() []string {
	base := []string{
		"PATH=/usr/sbin:/usr/bin:/sbin:/bin",
		"LANG=C.UTF-8",
		"HOME=/root",
		"USER=root",
	}
	if !diskencrypt.TestOverridesActive() {
		return base
	}
	for _, k := range []string{
		"AMASTAN_PRIV_LIVE_ROOT",
		"AMASTAN_APPLY_STATEDIR",
		"AMASTAN_NETPLAN_BIN",
		"AMASTAN_NETPLAN_TRY_MARKER",
		"AMASTAN_NETPLAN_TRY_READY",
		"AMASTAN_NETPLAN_TRY_WAIT_MS",
		"AMASTAN_PROBE_MARKER",
		"AMASTAN_PING_BIN",
		"AMASTAN_IP_BIN",
	} {
		if v, ok := resolveTestEnv(k); ok {
			base = append(base, k+"="+v)
		}
	}
	return base
}

// ScrubProcessEnv removes inherited environment before live verb handling.
func ScrubProcessEnv() {
	_ = os.Unsetenv("LD_PRELOAD")
	_ = os.Unsetenv("LD_LIBRARY_PATH")
	keeper := map[string]struct{}{
		"PATH": {}, "LANG": {}, "HOME": {}, "USER": {},
	}
	if diskencrypt.TestOverridesActive() {
		for _, k := range diskencrypt.TestGatedEnvVars() {
			keeper[k] = struct{}{}
		}
	}
	for _, kv := range os.Environ() {
		var k string
		for i := 0; i < len(kv); i++ {
			if kv[i] == '=' {
				k = kv[:i]
				break
			}
		}
		if k == "" {
			continue
		}
		if _, ok := keeper[k]; ok {
			continue
		}
		_ = os.Unsetenv(k)
	}
	_ = os.Setenv("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
	_ = os.Setenv("LANG", "C.UTF-8")
	if os.Geteuid() == 0 {
		_ = os.Setenv("HOME", "/root")
		_ = os.Setenv("USER", "root")
	}
}

func resolveTestEnv(key string) (string, bool) {
	return diskencrypt.ResolveTestEnv(key)
}
