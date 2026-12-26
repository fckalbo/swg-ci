//go:build linux

package linuxpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"log"
	"net"
	"sort"
	"strconv"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// TableName is the agent's own nftables table ("inet amastan_agent"). The agent never flushes the
// ruleset or touches another table, so ufw (iptables-nft tables) and firewalld (inet firewalld)
// keep theirs: a packet passes every base chain on the hook, so ours can only add drops, never
// open what theirs close.
const TableName = "amastan_agent"

const tableID = "inet " + TableName

// firewallRecord is the ledger's "applied.firewall": the fingerprint the table carries, the hash
// of the table as nft listed it right after loading, and the hash of the exact script loaded,
// which is kept (RestoreScriptFile) so the boot unit can load it again (L2 N1).
type firewallRecord struct {
	Fingerprint  string `json:"fingerprint"`
	TableSHA256  string `json:"table_sha256"`
	ScriptSHA256 string `json:"script_sha256,omitempty"`
}

// nftScript is the Windows Amastan-SWG-* rules (engine/firewall/platform_windows.go) as one nft
// transaction: declare, delete and recreate the agent's table, so a load is atomic and idempotent.
// Outbound only: loopback and TCP to the appliance first, DNS to the approved resolvers, then drop
// TCP to the web ports and DNS (UDP/TCP 53) everywhere else, IPv4 and IPv6. As on Windows, the
// appliance and every resolver must be IPv4 literals.
func nftScript(desired domain.DesiredState, fp string) (string, error) {
	gw := strings.TrimSpace(desired.Network.GatewayHost)
	if ip := net.ParseIP(gw); ip == nil || ip.To4() == nil {
		return "", fmt.Errorf("firewall: %q is not an IPv4 address", gw)
	}
	httpPort, httpsPort := desired.Network.HTTPPort, desired.Network.HTTPSPort
	if httpPort <= 0 {
		httpPort = 80
	}
	if httpsPort <= 0 {
		httpsPort = 443
	}
	ports := []int{httpPort}
	if httpsPort != httpPort {
		ports = append(ports, httpsPort)
	}
	sort.Ints(ports)
	portList := make([]string, len(ports))
	for i, p := range ports {
		portList[i] = strconv.Itoa(p)
	}
	dns := approvedDNS(desired)
	for _, d := range dns {
		if ip := net.ParseIP(d); ip == nil || ip.To4() == nil {
			return "", fmt.Errorf("firewall: %q is not an IPv4 address", d)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table %s\ndelete table %s\n", tableID, tableID)
	fmt.Fprintf(&b, "table %s {\n", tableID)
	b.WriteString("\tchain output {\n")
	b.WriteString("\t\ttype filter hook output priority filter; policy accept;\n")
	fmt.Fprintf(&b, "\t\toifname \"lo\" accept comment \"amastan-agent fp=%s\"\n", fp)
	fmt.Fprintf(&b, "\t\tip daddr %s meta l4proto tcp accept\n", gw)
	fmt.Fprintf(&b, "\t\tip daddr { %s } meta l4proto { tcp, udp } th dport 53 accept\n", strings.Join(dns, ", "))
	fmt.Fprintf(&b, "\t\ttcp dport { %s } drop\n", strings.Join(portList, ", "))
	b.WriteString("\t\tmeta l4proto { tcp, udp } th dport 53 drop\n")
	b.WriteString("\t}\n}\n")
	return b.String(), nil
}

// approvedDNS is the selection domain.FirewallFingerprint hashes (and Windows uses): the approved
// list, the DNS resolver, else the appliance.
func approvedDNS(desired domain.DesiredState) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[strings.ToLower(s)] {
			seen[strings.ToLower(s)] = true
			out = append(out, s)
		}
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

func sum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// ApplyFirewall loads the agent's table for an enabled firewall policy, or removes it (only it) for
// a disabled one (parity row 10). Without nft the order is refused as
// firewall:unsupported_no_nftables, which the ack carries to the console.
func (h *Host) ApplyFirewall(ctx context.Context, desired domain.DesiredState) error {
	mu.Lock()
	defer mu.Unlock()
	m, err := h.load()
	if err != nil {
		return err
	}
	fp := domain.FirewallFingerprint(desired)
	if fp == "" {
		if m.find("firewall", KindNftTable, tableID) == nil {
			return nil // nothing asked, nothing loaded
		}
		if err := h.needRoot(); err != nil {
			return err
		}
		var rem Removal
		if err := h.undo(ctx, m, Entry{Area: "firewall", Kind: KindNftTable, Path: tableID}, &rem); err != nil {
			return err
		}
		m.drop("firewall", KindNftTable, tableID)
		m.setApplied("firewall", nil)
		if err := h.forgetRestoreScript(); err != nil {
			return err
		}
		return h.save(m)
	}
	if err := h.needRoot(); err != nil {
		return err
	}
	if !h.Run.Has("nft") {
		return &pin.Refusal{
			Code:   "firewall:unsupported_no_nftables",
			Reason: "nft (nftables) is not installed on this PC, so the anti-bypass rules cannot be set",
		}
	}
	script, err := nftScript(desired, fp)
	if err != nil {
		return err
	}
	if _, err := h.Run.Run(ctx, []byte(script), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("load nftables table %s: %w", tableID, err)
	}
	m.record(Entry{Area: "firewall", Kind: KindNftTable, Path: tableID})
	listing, err := h.Run.Run(ctx, nil, "nft", "-s", "list", "table", "inet", TableName)
	if err != nil {
		m.setApplied("firewall", nil)
		if serr := h.save(m); serr != nil {
			return serr
		}
		return fmt.Errorf("read back nftables table %s: %w", tableID, err)
	}
	// Kept before the ledger names it: a ledger that names a script always has one on disk unless
	// someone removed it (then the boot restore says so).
	if err := h.writePrivate(RestoreScriptFile, []byte(script)); err != nil {
		m.setApplied("firewall", nil)
		if serr := h.save(m); serr != nil {
			return serr
		}
		return fmt.Errorf("keep the nftables script for the boot restore: %w", err)
	}
	m.setApplied("firewall", firewallRecord{Fingerprint: fp, TableSHA256: sum(listing), ScriptSHA256: sum([]byte(script))})
	return h.save(m)
}

// FirewallFingerprint is the fingerprint of the live table: the one recorded at load when nft lists
// the table exactly as it was loaded, else "" (no table, no nft, or rules changed by hand).
func (h *Host) FirewallFingerprint(ctx context.Context) string {
	mu.Lock()
	defer mu.Unlock()
	m, err := h.load()
	if err != nil {
		log.Printf("swg-agent firewall: %v", err)
		return ""
	}
	var rec firewallRecord
	if !m.applied("firewall", &rec) || !h.Run.Has("nft") {
		return ""
	}
	// A table loaded by an agent that kept no script for the boot restore (before L2 N1) is
	// loaded once more, so the script is kept from now on.
	if rec.ScriptSHA256 == "" {
		return ""
	}
	listing, err := h.Run.Run(ctx, nil, "nft", "-s", "list", "table", "inet", TableName)
	if err != nil {
		return ""
	}
	if sum(listing) != rec.TableSHA256 {
		log.Printf("swg-agent firewall: nftables table %s differs from what the agent loaded", tableID)
		return ""
	}
	return rec.Fingerprint
}
