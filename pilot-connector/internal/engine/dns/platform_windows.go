//go:build windows

package dns

import (
	"fmt"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"golang.org/x/sys/windows/registry"
)

func platformDNSHooks() (
	apply func(dns domain.DNSPolicy) error,
	observe func() (mode string, err error),
) {
	return applyWinDNS, observeWinDNS
}

func applyWinDNS(dns domain.DNSPolicy) error {
	// Day-1: record DNS intent under policy hive. NRPT/netsh appliance resolver
	// is Phase 2 — observe reports "intent:<mode>" so we never claim real NRPT OK.
	key, _, err := registry.CreateKey(
		registry.LOCAL_MACHINE,
		`SOFTWARE\Policies\AI-SWG\DNS`,
		registry.SET_VALUE,
	)
	if err != nil {
		key, _, err = registry.CreateKey(
			registry.CURRENT_USER,
			`SOFTWARE\AI-SWG\DNS`,
			registry.SET_VALUE,
		)
		if err != nil {
			return fmt.Errorf("dns policy key: %w", err)
		}
	}
	defer key.Close()
	mode := dns.Mode
	if mode == "" {
		mode = "none"
	}
	if strings.EqualFold(mode, "none") {
		_ = key.SetStringValue("Mode", "none")
		_ = key.SetStringValue("AppliedMode", "none")
		_ = key.SetDWordValue("NRPTApplied", 0)
		return nil
	}
	// Prefix so observe can distinguish staged intent from real NRPT.
	_ = key.SetStringValue("Mode", "intent:"+mode)
	_ = key.SetStringValue("AppliedMode", mode)
	if dns.ResolverHost != "" {
		_ = key.SetStringValue("ResolverHost", dns.ResolverHost)
	}
	force := uint32(0)
	if dns.ForceApplianceResolver {
		force = 1
	}
	_ = key.SetDWordValue("ForceApplianceResolver", force)
	_ = key.SetDWordValue("NRPTApplied", 0) // honest: not applied yet
	return nil
}

func observeWinDNS() (string, error) {
	for _, path := range []string{
		`SOFTWARE\Policies\AI-SWG\DNS`,
		`SOFTWARE\AI-SWG\DNS`,
	} {
		root := registry.LOCAL_MACHINE
		if path == `SOFTWARE\AI-SWG\DNS` {
			root = registry.CURRENT_USER
		}
		key, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
		if err != nil {
			continue
		}
		// Prefer AppliedMode (logical desired mode). Mode may be "intent:<mode>".
		applied, _, errApplied := key.GetStringValue("AppliedMode")
		mode, _, errMode := key.GetStringValue("Mode")
		key.Close()
		if errApplied == nil && applied != "" {
			return applied, nil
		}
		if errMode == nil && mode != "" {
			if len(mode) > 7 && mode[:7] == "intent:" {
				return mode[7:], nil
			}
			return mode, nil
		}
	}
	return "none", nil
}
