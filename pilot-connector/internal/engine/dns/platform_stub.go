//go:build !windows

package dns

import "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"

func platformDNSHooks() (
	apply func(dns domain.DNSPolicy) error,
	observe func() (mode string, err error),
) {
	return nil, func() (string, error) { return "none", nil }
}
