package priv

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

const defaultNetplanTryWait = 20 * time.Second

// NetplanTryWaitDuration is how long we wait for trial config before probing.
func NetplanTryWaitDuration() time.Duration {
	if s, ok := diskencrypt.ResolveTestEnv("AMASTAN_NETPLAN_TRY_WAIT_MS"); ok && strings.TrimSpace(s) != "" {
		var ms int
		if _, err := fmt.Sscanf(strings.TrimSpace(s), "%d", &ms); err == nil && ms > 0 {
			return time.Duration(ms) * time.Millisecond
		}
	}
	return defaultNetplanTryWait
}

// WaitNetplanTryApplied blocks until netplan try has applied trial config.
//
// Netplan 1.1.x touches /run/netplan/netplan-try.ready in touch_ready_stamp() after
// NetplanApply and before waiting for confirmation (try_command.py). dbus.c polls the
// same path when Try() is invoked over DBus. Some images never create the stamp when
// stdin is not a TTY, so we also accept the staged management address on the NIC.
func WaitNetplanTryApplied(nic, mgmtIP string) error {
	timeout := NetplanTryWaitDuration()
	deadline := time.Now().Add(timeout)
	readyPath := ResolveNetplanTryReadyPath()
	nic = strings.TrimSpace(nic)
	mgmtIP = strings.TrimSpace(mgmtIP)
	if i := strings.IndexByte(mgmtIP, '/'); i >= 0 {
		mgmtIP = mgmtIP[:i]
	}
	for time.Now().Before(deadline) {
		if _, err := os.Stat(readyPath); err == nil {
			return nil
		}
		if nic != "" && mgmtIP != "" && addressOnInterface(nic, mgmtIP) {
			return nil
		}
		time.Sleep(200 * time.Millisecond)
	}
	if nic != "" && mgmtIP != "" {
		return fmt.Errorf("netplan try: timed out waiting for management address %s on %s (also no stamp at %s)", mgmtIP, nic, readyPath)
	}
	return fmt.Errorf("netplan try: timed out waiting for ready stamp at %s", readyPath)
}
