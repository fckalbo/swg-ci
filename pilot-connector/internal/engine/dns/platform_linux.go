//go:build linux

package dns

import (
	"context"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
)

func platformDNSHooks() (
	apply func(dns domain.DNSPolicy) error,
	observe func() (mode string, err error),
) {
	return linuxDNSHooks(linuxpolicy.System())
}

// NewLinuxEnforcer is the DNS enforcer on h (W7-LINUX L2). The service uses NewEnforcer (the PC
// itself); tests pass a temporary root and a fake runner.
func NewLinuxEnforcer(h *linuxpolicy.Host) *Enforcer {
	e := &Enforcer{}
	e.ApplyHook, e.ObserveHook = linuxDNSHooks(h)
	return e
}

// linuxDNSHooks: DNS is intent-only, as on Windows (platform_windows.go records the intent under the
// policy hive with NRPTApplied=0): apply records the intent, never applies it; observe reads the
// record back (parity row 11).
func linuxDNSHooks(h *linuxpolicy.Host) (
	apply func(dns domain.DNSPolicy) error,
	observe func() (mode string, err error),
) {
	return func(d domain.DNSPolicy) error { return h.RecordDNSIntent(context.Background(), d) },
		func() (string, error) { return h.DNSIntent(context.Background()), nil }
}
