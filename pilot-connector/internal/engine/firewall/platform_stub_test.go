//go:build !windows && !linux

package firewall

import (
	"context"
	"errors"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// W7-LINUX R2: off Windows and Linux (macOS and the rest) the agent applies none of this either.
// These stubs returned nil / "ok", so the journal said applied while nothing was. Runs here under
// GOOS=js (node); on macOS it is the same file.

func enabledOrder() domain.DesiredState {
	return domain.DesiredState{
		Network:  domain.NetworkPolicy{ProxyMode: "direct", GatewayHost: "192.0.2.79", HTTPPort: 80},
		Firewall: domain.FirewallPolicy{Enabled: true},
	}
}

func TestOtherOSFirewallApplyIsRefusedAsUnsupported(t *testing.T) {
	if domain.FirewallFingerprint(enabledOrder()) == "" {
		t.Fatal("precondition: the order must ask for rules")
	}
	err := NewEnforcer().Apply(context.Background(), enabledOrder())
	var r *pin.Refusal
	if !errors.As(err, &r) || r.Code != "firewall:unsupported_os" {
		t.Fatalf("want refusal firewall:unsupported_os, got %v", err)
	}
}

func TestOtherOSFirewallDisabledAsksNothing(t *testing.T) {
	if err := NewEnforcer().Apply(context.Background(), domain.DesiredState{}); err != nil {
		t.Fatalf("a disabled firewall asks for no rules: %v", err)
	}
	fp, _ := NewEnforcer().Observe(context.Background())
	if fp != "" {
		t.Fatalf("no rules are set here, Observe must say none, got %q", fp)
	}
}
