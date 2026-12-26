//go:build linux

package linuxagent

import (
	"context"
	"fmt"
	"io"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
)

// W7-LINUX L2 N1 (parity row 10): `amastan-agent firewall-restore`, run by the boot unit
// amastan-agent-firewall.service before the network is up, loads the anti-bypass table the agent
// last loaded (linuxpolicy.RestoreFirewall checks the kept script's hash first). Exit 0 when it
// was restored or nothing was ever loaded; exit 1 when it loaded nothing for a reason, so the unit
// shows failed and the journal names it. The service then carries the reason's code in the
// report's refused list until a heartbeat carrying it is accepted (channels_linux.go).

// firewallRestoreHost is the PC; tests use a temporary root.
var firewallRestoreHost = linuxpolicy.System

func cmdFirewallRestore(stdout, stderr io.Writer) int {
	res := firewallRestoreHost().RestoreFirewall(context.Background())
	switch {
	case res.Restored:
		fmt.Fprintln(stdout, "amastan-agent firewall-restore: the anti-bypass table inet "+linuxpolicy.TableName+" was restored")
		return 0
	case res.Code == "":
		fmt.Fprintln(stdout, "amastan-agent firewall-restore: no anti-bypass table was loaded on this PC; nothing to restore")
		return 0
	}
	fmt.Fprintf(stderr, "amastan-agent firewall-restore: refused (%s): %s. Nothing was loaded; the service reports it and loads the table again once the appliance answers.\n", res.Code, res.Reason)
	return 1
}

// restoreCodes is the refused-list code of a boot restore that loaded nothing, until reported.
func restoreCodes() []string { return firewallRestoreHost().FirewallRestoreCodes() }

// restoreReported: the appliance accepted a heartbeat carrying the codes.
func restoreReported() { firewallRestoreHost().FirewallRestoreReported() }
