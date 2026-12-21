//go:build linux

package firewall

import (
	"context"
	"errors"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 (row 10): the Linux agent loads its own nftables table (P1a refused it as
// firewall:unsupported_os until this work). Without nft it says so by name.

func enabledOrder() domain.DesiredState {
	return domain.DesiredState{
		Network:  domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: "192.0.2.79", HTTPPort: 80},
		Firewall: domain.FirewallPolicy{Enabled: true},
	}
}

func TestLinuxFirewallApplyLoadsTheTableAndObserveIsItsFingerprint(t *testing.T) {
	h, r := lt.New(t)
	e := NewLinuxEnforcer(h)
	if err := e.Apply(context.Background(), enabledOrder()); err != nil {
		t.Fatal(err)
	}
	if r.Table() == "" {
		t.Fatal("no table loaded")
	}
	fp, _ := e.Observe(context.Background())
	if want := domain.FirewallFingerprint(enabledOrder()); fp != want {
		t.Fatalf("observe = %q, want %q", fp, want)
	}
}

func TestLinuxFirewallWithoutNftablesIsRefusedByName(t *testing.T) {
	h, r := lt.New(t)
	r.Missing["nft"] = true
	err := NewLinuxEnforcer(h).Apply(context.Background(), enabledOrder())
	var refusal *pin.Refusal
	if !errors.As(err, &refusal) || refusal.Code != "firewall:unsupported_no_nftables" {
		t.Fatalf("want refusal firewall:unsupported_no_nftables, got %v", err)
	}
}

func TestLinuxFirewallDisabledAsksNothing(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	if err := NewEnforcer().Apply(context.Background(), domain.DesiredState{}); err != nil {
		t.Fatalf("a disabled firewall asks for no rules: %v", err)
	}
	fp, _ := NewEnforcer().Observe(context.Background())
	if fp != "" {
		t.Fatalf("no rules were loaded on this host, Observe must say none, got %q", fp)
	}
}
