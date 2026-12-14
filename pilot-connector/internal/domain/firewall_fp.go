package domain

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"sort"
	"strings"
)

// FirewallFingerprint returns a stable hash of the WFAS policy the agent should apply.
// Empty string means "no Amastan firewall rules" (disabled or missing gateway).
func FirewallFingerprint(desired DesiredState) string {
	if !desired.Firewall.Enabled {
		return ""
	}
	gw := strings.TrimSpace(desired.Network.GatewayHost)
	if gw == "" || net.ParseIP(gw) == nil && !looksLikeHost(gw) {
		return ""
	}
	httpPort := desired.Network.HTTPPort
	if httpPort <= 0 {
		httpPort = 80
	}
	httpsPort := desired.Network.HTTPSPort
	if httpsPort <= 0 {
		httpsPort = 443
	}
	dns := approvedDNSList(desired)
	sort.Strings(dns)
	raw := fmt.Sprintf("v1|gw=%s|http=%d|https=%d|dns=%s",
		strings.ToLower(gw), httpPort, httpsPort, strings.Join(dns, ","))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16])
}

func approvedDNSList(desired DesiredState) []string {
	seen := map[string]struct{}{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s == "" {
			return
		}
		key := strings.ToLower(s)
		if _, ok := seen[key]; ok {
			return
		}
		seen[key] = struct{}{}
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

func looksLikeHost(s string) bool {
	if strings.ContainsAny(s, " \t/") {
		return false
	}
	return strings.Contains(s, ".") || net.ParseIP(s) != nil
}
