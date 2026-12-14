//go:build !windows

package firewall

import "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"

func platformFirewallHooks() (
	apply func(desired domain.DesiredState) error,
	observe func() (fingerprint string, err error),
) {
	return func(domain.DesiredState) error { return nil },
		func() (string, error) { return "", nil }
}
