//go:build linux

package linuxpolicy_test

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 item 3 (row 10): nftables anti-bypass in a table of our own, rules equivalent to the
// Windows Amastan-SWG-* rules (engine/firewall/platform_windows.go): outbound TCP to the web ports
// only to the appliance, DNS only to the approved resolvers, loopback and the appliance never
// blocked. Other tables (ufw, firewalld) are never touched; observe is the fingerprint of the live
// table; the table goes on uninstall.

func firewallOrder() domain.DesiredState {
	return domain.DesiredState{
		Network:  domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: gw, HTTPPort: 80, HTTPSPort: 443},
		Firewall: domain.FirewallPolicy{Enabled: true, ApprovedDNS: []string{"192.0.2.53"}},
	}
}

func TestFirewallRulesMirrorTheWindowsRules(t *testing.T) {
	h, r := lt.New(t)
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	script := r.LastScript()
	if script == "" {
		t.Fatal("no ruleset loaded with nft -f")
	}
	if strings.Contains(script, "flush") {
		t.Fatalf("the agent must never flush a ruleset or chain it does not own:\n%s", script)
	}
	for _, m := range regexp.MustCompile(`table (\S+) (\S+)`).FindAllStringSubmatch(script, -1) {
		if m[1] != "inet" || m[2] != "amastan_agent" {
			t.Fatalf("the script touches a table that is not ours: %q\n%s", m[0], script)
		}
	}
	mustContain(t, "ruleset", script,
		"type filter hook output priority filter; policy accept;",
		`oifname "lo" accept`,
		"ip daddr 192.0.2.79 meta l4proto tcp accept",
		"ip daddr { 192.0.2.53 } meta l4proto { tcp, udp } th dport 53 accept",
		"tcp dport { 80, 443 } drop",
		"meta l4proto { tcp, udp } th dport 53 drop")
	// Loopback and the appliance are accepted before anything is dropped.
	firstDrop := strings.Index(script, " drop")
	for _, accept := range []string{`oifname "lo" accept`, "ip daddr 192.0.2.79 meta l4proto tcp accept", "th dport 53 accept"} {
		if i := strings.Index(script, accept); i < 0 || i > firstDrop {
			t.Errorf("%q must come before the first drop", accept)
		}
	}
	// Loaded atomically: declare, delete and recreate in one nft transaction (one call).
	if n := len(r.CallsTo("nft -f -")); n != 1 {
		t.Errorf("one atomic load expected, got %d", n)
	}
	mustContain(t, "ruleset", script, "table inet amastan_agent\ndelete table inet amastan_agent\n")
}

func TestFirewallObserveIsTheFingerprintOfTheLiveTable(t *testing.T) {
	h, r := lt.New(t)
	want := domain.FirewallFingerprint(firewallOrder())
	if got := h.FirewallFingerprint(ctx); got != "" {
		t.Fatalf("nothing loaded: fingerprint must be empty, got %q", got)
	}
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	if got := h.FirewallFingerprint(ctx); got != want {
		t.Fatalf("fingerprint = %q, want %q", got, want)
	}
	mustContain(t, "live table", r.Table(), want)

	// A rule edited by hand: the live table no longer matches what was loaded.
	r.SetTable(strings.Replace(r.Table(), "tcp dport { 80, 443 } drop", "tcp dport { 80, 443 } accept", 1))
	if got := h.FirewallFingerprint(ctx); got != "" {
		t.Fatalf("an edited table must not report the fingerprint, got %q", got)
	}
	// The table deleted by hand.
	r.SetTable("")
	if got := h.FirewallFingerprint(ctx); got != "" {
		t.Fatalf("a deleted table must not report the fingerprint, got %q", got)
	}
	// One apply puts it back.
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	if got := h.FirewallFingerprint(ctx); got != want {
		t.Fatalf("after repair fingerprint = %q, want %q", got, want)
	}
}

func TestFirewallWithoutNftablesIsRefusedByName(t *testing.T) {
	h, r := lt.New(t)
	r.Missing["nft"] = true
	err := h.ApplyFirewall(ctx, firewallOrder())
	var refusal *pin.Refusal
	if !errors.As(err, &refusal) || refusal.Code != "firewall:unsupported_no_nftables" {
		t.Fatalf("want refusal firewall:unsupported_no_nftables, got %v", err)
	}
	if got := h.FirewallFingerprint(ctx); got != "" {
		t.Fatalf("no nft: nothing is loaded, got %q", got)
	}
}

func TestFirewallRefusesWhatTheWindowsRulesRefuse(t *testing.T) {
	for name, mutate := range map[string]func(*domain.DesiredState){
		"gateway host name": func(d *domain.DesiredState) { d.Network.GatewayHost = "appliance.example" },
		"IPv6 resolver":     func(d *domain.DesiredState) { d.Firewall.ApprovedDNS = []string{"2001:db8::53"} },
	} {
		t.Run(name, func(t *testing.T) {
			h, r := lt.New(t)
			order := firewallOrder()
			mutate(&order)
			if err := h.ApplyFirewall(ctx, order); err == nil {
				t.Fatal("must be refused before anything is loaded")
			}
			if n := len(r.CallsTo("nft -f")); n != 0 {
				t.Fatalf("nothing may be loaded, got %d loads", n)
			}
		})
	}
}

func TestFirewallDisabledRemovesOnlyOurTable(t *testing.T) {
	h, r := lt.New(t)
	if err := h.ApplyFirewall(ctx, firewallOrder()); err != nil {
		t.Fatal(err)
	}
	if err := h.ApplyFirewall(ctx, domain.DesiredState{}); err != nil {
		t.Fatal(err)
	}
	if got := r.CallsTo("nft delete"); len(got) != 1 || got[0] != "nft delete table inet amastan_agent" {
		t.Fatalf("want exactly our table deleted, got %v", got)
	}
	if r.Table() != "" || h.FirewallFingerprint(ctx) != "" {
		t.Fatal("the table must be gone")
	}
}

func TestFirewallDisabledWithNothingLoadedRunsNothing(t *testing.T) {
	h, r := lt.New(t)
	if err := h.ApplyFirewall(ctx, domain.DesiredState{}); err != nil {
		t.Fatal(err)
	}
	if len(r.Calls) != 0 {
		t.Fatalf("nothing asked and nothing loaded: no command may run, got %v", r.Calls)
	}
}
