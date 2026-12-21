//go:build !windows && !linux

package dns

import (
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// errDNSUnsupported: off Windows and Linux (macOS and the rest) the agent records no DNS intent;
// Apply returned nil as if it had (W7-LINUX R2). Mode "none" asks for nothing, so it is not refused.
var errDNSUnsupported = &pin.Refusal{
	Code:   "dns:unsupported_os",
	Reason: "this agent does not record DNS intent on this system",
}

func platformDNSHooks() (
	apply func(dns domain.DNSPolicy) error,
	observe func() (mode string, err error),
) {
	return func(dns domain.DNSPolicy) error {
			if strings.EqualFold(strings.TrimSpace(dns.Mode), "none") {
				return nil
			}
			return errDNSUnsupported
		},
		func() (string, error) { return "none", nil }
}
