//go:build windows

package firewall

import (
	"fmt"
	"os/exec"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"golang.org/x/sys/windows/registry"
)

const (
	rulePrefix = "Amastan-SWG-"
	regPath    = `SOFTWARE\AI-SWG\Firewall`
)

func platformFirewallHooks() (
	apply func(desired domain.DesiredState) error,
	observe func() (fingerprint string, err error),
) {
	return applyWinFirewall, observeWinFirewall
}

func applyWinFirewall(desired domain.DesiredState) error {
	fp := domain.FirewallFingerprint(desired)
	if fp == "" {
		_ = deleteAmastanRules()
		return writeFingerprint("")
	}
	gw := strings.TrimSpace(desired.Network.GatewayHost)
	httpPort := desired.Network.HTTPPort
	if httpPort <= 0 {
		httpPort = 80
	}
	httpsPort := desired.Network.HTTPSPort
	if httpsPort <= 0 {
		httpsPort = 443
	}
	dns := approvedDNS(desired)
	// Validate everything BEFORE touching the current rules: a bad input keeps the last good state.
	webBlock, err := ipv4ExceptRanges([]string{gw})
	if err != nil {
		return err
	}
	dnsBlock, err := ipv4ExceptRanges(dns)
	if err != nil {
		return err
	}
	_ = deleteAmastanRules()
	// Explicit block beats explicit allow in Windows Firewall, so the block rules exclude the
	// appliance / approved resolvers by address range instead of relying on allow rules.
	if err := netshAdd(rulePrefix+"AllowApplianceTCP", "out", "allow", "TCP", gw, ""); err != nil {
		return err
	}
	ports := map[string]string{
		"BlockHTTP":    fmt.Sprintf("%d", httpPort),
		"BlockHTTPS":   fmt.Sprintf("%d", httpsPort),
		"BlockDNS-TCP": "53",
	}
	for name, port := range ports {
		remote := webBlock
		if strings.HasPrefix(name, "BlockDNS") {
			remote = dnsBlock
		}
		if err := netshAdd(rulePrefix+name, "out", "block", "TCP", remote, port); err != nil {
			return err
		}
		if err := netshAdd(rulePrefix+name+"-v6", "out", "block", "TCP", ipv6AllButLoopback, port); err != nil {
			return err
		}
	}
	if err := netshAdd(rulePrefix+"BlockDNS-UDP", "out", "block", "UDP", dnsBlock, "53"); err != nil {
		return err
	}
	if err := netshAdd(rulePrefix+"BlockDNS-UDP-v6", "out", "block", "UDP", ipv6AllButLoopback, "53"); err != nil {
		return err
	}
	return writeFingerprint(fp)
}

func approvedDNS(desired domain.DesiredState) []string {
	// Same selection as domain.FirewallFingerprint inputs.
	seen := map[string]struct{}{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		k := strings.ToLower(s)
		if _, ok := seen[k]; ok {
			return
		}
		seen[k] = struct{}{}
		out = append(out, s)
	}
	for _, s := range desired.Firewall.ApprovedDNS {
		add(s)
	}
	add(desired.DNS.ResolverHost)
	if len(out) == 0 {
		add(desired.Network.GatewayHost)
	}
	return out
}

func observeWinFirewall() (string, error) {
	fp, err := readFingerprint()
	if err != nil {
		return "", nil
	}
	if fp == "" {
		return "", nil
	}
	// If registry says applied but the allow rule is gone, treat as drifted (empty).
	if !ruleExists(rulePrefix + "AllowApplianceTCP") {
		_ = writeFingerprint("")
		return "", nil
	}
	return fp, nil
}

func deleteAmastanRules() error {
	names := []string{
		rulePrefix + "AllowApplianceTCP",
		rulePrefix + "AllowDNS-UDP",
		rulePrefix + "AllowDNS-TCP",
		rulePrefix + "BlockHTTP",
		rulePrefix + "BlockHTTPS",
		rulePrefix + "BlockDNS-UDP",
		rulePrefix + "BlockDNS-TCP",
		rulePrefix + "BlockHTTP-v6",
		rulePrefix + "BlockHTTPS-v6",
		rulePrefix + "BlockDNS-UDP-v6",
		rulePrefix + "BlockDNS-TCP-v6",
	}
	for _, name := range names {
		_ = exec.Command("netsh", "advfirewall", "firewall", "delete", "rule", "name="+name).Run()
	}
	return nil
}

func netshAdd(name, dir, action, protocol, remoteIP, remotePort string) error {
	args := []string{
		"advfirewall", "firewall", "add", "rule",
		"name=" + name,
		"dir=" + dir,
		"action=" + action,
		"protocol=" + protocol,
		"enable=yes",
		"profile=any",
	}
	if remoteIP != "" {
		args = append(args, "remoteip="+remoteIP)
	}
	if remotePort != "" {
		args = append(args, "remoteport="+remotePort)
	}
	out, err := exec.Command("netsh", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("netsh add %s: %w (%s)", name, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func ruleExists(name string) bool {
	out, err := exec.Command("netsh", "advfirewall", "firewall", "show", "rule", "name="+name).CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), name)
}

func writeFingerprint(fp string) error {
	key, _, err := registry.CreateKey(registry.LOCAL_MACHINE, regPath, registry.SET_VALUE)
	if err != nil {
		return fmt.Errorf("firewall registry: %w", err)
	}
	defer key.Close()
	return key.SetStringValue("Fingerprint", fp)
}

func readFingerprint() (string, error) {
	key, err := registry.OpenKey(registry.LOCAL_MACHINE, regPath, registry.QUERY_VALUE)
	if err != nil {
		return "", err
	}
	defer key.Close()
	v, _, err := key.GetStringValue("Fingerprint")
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(v), nil
}

// ClearRules removes Amastan WFAS rules (uninstall path).
func ClearRules() error {
	_ = deleteAmastanRules()
	return writeFingerprint("")
}
