//go:build linux

package firewall

import (
	"context"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
)

func platformFirewallHooks() (
	apply func(desired domain.DesiredState) error,
	observe func() (fingerprint string, err error),
) {
	return linuxFirewallHooks(linuxpolicy.System())
}

// NewLinuxEnforcer is the firewall enforcer on h (W7-LINUX L2). The service uses NewEnforcer (the
// PC itself); tests pass a temporary root and a fake runner.
func NewLinuxEnforcer(h *linuxpolicy.Host) *Enforcer {
	e := &Enforcer{}
	e.ApplyHook, e.ObserveHook = linuxFirewallHooks(h)
	return e
}

// linuxFirewallHooks: apply loads the agent's own nftables table "inet amastan_agent" with rules
// equivalent to the Windows Amastan-SWG-* rules, or removes only that table when the firewall is
// disabled (parity row 10); without nft it is refused as firewall:unsupported_no_nftables. Observe
// is the fingerprint of the live table, "" when it is missing or was changed by hand.
func linuxFirewallHooks(h *linuxpolicy.Host) (
	apply func(desired domain.DesiredState) error,
	observe func() (fingerprint string, err error),
) {
	return func(desired domain.DesiredState) error { return h.ApplyFirewall(context.Background(), desired) },
		func() (string, error) { return h.FirewallFingerprint(context.Background()), nil }
}
