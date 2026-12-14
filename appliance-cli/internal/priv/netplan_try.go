package priv

import (
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// NetplanTryReadyPath is the stamp netplan try touches when awaiting confirmation.
// Canonical netplan: try_command.py touch_ready_stamp() writes this file after
// NetplanApply() and before get_confirmation_input(); see
// https://github.com/canonical/netplan/blob/main/netplan_cli/cli/commands/try_command.py
// and dbus.c polling the same path (Try over DBus). Documented in netplan try(8) 1.1.x.
const NetplanTryReadyPath = "/run/netplan/netplan-try.ready"

// ResolveNetplanTryReadyPath allows tests to override the ready stamp location.
func ResolveNetplanTryReadyPath() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_NETPLAN_TRY_READY"); ok && strings.TrimSpace(p) != "" {
		return strings.TrimSpace(p)
	}
	return NetplanTryReadyPath
}
