package breakglass

import (
	"fmt"
	"net"
	"os"
	"path/filepath"
)

// RefuseNoMgmtIP: the management address is unknown, so sshd could not be
// limited to it. Install refuses rather than listen on every address.
const RefuseNoMgmtIP RefusalReason = "management-address-not-set"

const (
	sshListenPort = "22"
	// sshd reads this (ListenAddress) and so does `sshd -T`, which status checks.
	defaultSSHDListenConf = "/etc/ssh/sshd_config.d/60-amastan-breakglass-listen.conf"
	// Ubuntu 24.04 runs sshd from ssh.socket. Its generator writes
	// /run/systemd/generator/ssh.socket.d/addresses.conf from sshd_config; a file
	// of the same name under /etc replaces that one, so the socket binds only here.
	defaultSSHSocketDropin = "/etc/systemd/system/ssh.socket.d/addresses.conf"
)

// ResolveSSHDListenConfPath is the sshd_config.d fragment holding ListenAddress.
func ResolveSSHDListenConfPath() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_SSHD_LISTEN_CONF"); ok && p != "" {
		return p
	}
	if dir := testListenDir(); dir != "" {
		return filepath.Join(dir, "sshd-listen.conf")
	}
	return defaultSSHDListenConf
}

// ResolveSSHSocketDropinPath is the ssh.socket drop-in holding ListenStream.
func ResolveSSHSocketDropinPath() string {
	if p, ok := testEnv("AMASTAN_BREAKGLASS_SSH_SOCKET_DROPIN"); ok && p != "" {
		return p
	}
	if dir := testListenDir(); dir != "" {
		return filepath.Join(dir, "ssh.socket.conf")
	}
	return defaultSSHSocketDropin
}

// testListenDir keeps unit tests (systemctl recorded in the control log) off /etc.
func testListenDir() string {
	if ResolveSSHControlLog() == "" {
		return ""
	}
	return ResolveStateDir()
}

// ManagementIP returns SWG_MGMT_IP from runtime.env (written by Setup), or "".
func ManagementIP() string {
	ip := net.ParseIP(resolveMgmtIP())
	if ip == nil || ip.IsUnspecified() || ip.IsLoopback() {
		return ""
	}
	return ip.String()
}

// sshdListenConf is the sshd_config.d fragment for the management address.
func sshdListenConf(ip string) string {
	return "# Written by amastan-breakglass install: support SSH on the management address only.\n" +
		"ListenAddress " + net.JoinHostPort(ip, sshListenPort) + "\n"
}

// sshSocketDropin binds ssh.socket to the management address only. FreeBind
// lets the socket start at boot before the address is configured.
func sshSocketDropin(ip string) string {
	return "# Written by amastan-breakglass install: support SSH on the management address only.\n" +
		"[Socket]\nListenStream=\nListenStream=" + net.JoinHostPort(ip, sshListenPort) + "\nFreeBind=yes\n"
}

// writeListenConfig limits sshd and ssh.socket to the management address.
func writeListenConfig(ip string) error {
	if net.ParseIP(ip) == nil {
		return fmt.Errorf("invalid management address %q", ip)
	}
	for path, body := range map[string]string{
		ResolveSSHDListenConfPath():  sshdListenConf(ip),
		ResolveSSHSocketDropinPath(): sshSocketDropin(ip),
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			return err
		}
		_ = os.Chmod(path, 0o644)
	}
	return runSystemctl("daemon-reload")
}
