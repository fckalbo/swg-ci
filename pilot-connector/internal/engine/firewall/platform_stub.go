//go:build !windows && !linux

package firewall

import (
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// errFirewallUnsupported: off Windows and Linux (macOS and the rest) the agent sets no firewall
// rules; an order for rules returned nil as if applied (W7-LINUX R2). A disabled firewall asks for
// no rules, and Observe truly reports none.
var errFirewallUnsupported = &pin.Refusal{
	Code:   "firewall:unsupported_os",
	Reason: "this agent does not set firewall rules on this system",
}

func platformFirewallHooks() (
	apply func(desired domain.DesiredState) error,
	observe func() (fingerprint string, err error),
) {
	return func(desired domain.DesiredState) error {
			if domain.FirewallFingerprint(desired) == "" {
				return nil
			}
			return errFirewallUnsupported
		},
		func() (string, error) { return "", nil }
}
