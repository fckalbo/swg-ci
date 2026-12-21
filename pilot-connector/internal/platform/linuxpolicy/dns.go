//go:build linux

package linuxpolicy

import (
	"context"
	"log"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// dnsIntent is the ledger's "applied.dns". Applied is always false: as on Windows
// (engine/dns/platform_windows.go, NRPTApplied=0), the DNS intent is recorded, never applied.
type dnsIntent struct {
	Mode         string `json:"mode"`
	ResolverHost string `json:"resolver_host,omitempty"`
	Force        bool   `json:"force_appliance_resolver"`
	Applied      bool   `json:"applied"`
}

// RecordDNSIntent records the appliance's DNS intent (parity row 11). Nothing on the PC changes:
// no resolver, no systemd-resolved drop-in, no command.
func (h *Host) RecordDNSIntent(ctx context.Context, d domain.DNSPolicy) error {
	mu.Lock()
	defer mu.Unlock()
	m, err := h.load()
	if err != nil {
		return err
	}
	in := dnsIntent{Mode: strings.ToLower(strings.TrimSpace(d.Mode)), Force: d.ForceApplianceResolver}
	if in.Mode == "" {
		in.Mode = "none"
	}
	if in.Mode != "none" {
		in.ResolverHost = strings.TrimSpace(d.ResolverHost)
	}
	m.setApplied("dns", in)
	return h.save(m)
}

// DNSIntent reads the recorded intent back: its mode, "none" when nothing was recorded, and
// "unknown" when the ledger cannot be read (never a mode the agent did not record).
func (h *Host) DNSIntent(ctx context.Context) string {
	mu.Lock()
	defer mu.Unlock()
	m, err := h.load()
	if err != nil {
		log.Printf("swg-agent dns: %v", err)
		return "unknown"
	}
	var in dnsIntent
	if !m.applied("dns", &in) {
		return "none"
	}
	return in.Mode
}
