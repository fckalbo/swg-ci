package breakglass

import (
	"bufio"
	"bytes"
	"fmt"
	"net"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
)

// SSHDListenWarnings runs sshd -T and warns when listenaddress is not the management IP (G2 should bind mgmt only).
func SSHDListenWarnings() []string {
	if ResolveSSHControlLog() != "" {
		return nil
	}
	mgmt := resolveMgmtIP()
	if mgmt == "" {
		return []string{fmt.Sprintf("SWG_MGMT_IP unknown; cannot verify sshd listenaddress (set via D-11 amastan-priv runtime-set SWG_MGMT_IP=<addr> → %s)", RuntimeMgmtEnvFile)}
	}
	cmd := execFixed(resolveSshd(), "-T")
	out, err := cmd.Output()
	if err != nil {
		return []string{fmt.Sprintf("sshd -T failed: %v", err)}
	}
	var warns []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "listenaddress ") {
			continue
		}
		addr := strings.TrimSpace(strings.TrimPrefix(line, "listenaddress "))
		if addr == "" {
			continue
		}
		host := addr
		if h, _, err := net.SplitHostPort(addr); err == nil {
			host = h
		}
		if host != mgmt && host != "127.0.0.1" && host != "::1" {
			warns = append(warns, fmt.Sprintf("sshd listenaddress %s is not management %s (G2 sshd_config)", addr, mgmt))
		}
	}
	return warns
}

func resolveMgmtIP() string {
	if ip, ok := testEnv("AMASTAN_BREAKGLASS_MGMT_IP"); ok && ip != "" {
		return ip
	}
	paths := selftest.RuntimeEnvPaths("")
	if p, ok := testEnv("AMASTAN_BREAKGLASS_RUNTIME_ENV"); ok && p != "" {
		paths = []string{p}
	}
	env, _ := selftest.LoadRuntimeEnv(paths)
	return strings.TrimSpace(env["SWG_MGMT_IP"])
}
