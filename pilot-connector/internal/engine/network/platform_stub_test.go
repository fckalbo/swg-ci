//go:build !windows && !linux

package network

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

func TestOtherOSProxyApplyDirectIsRefusedAsUnsupported(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	err := NewEnforcer().Apply(context.Background(), domain.NetworkPolicy{
		ProxyMode: "direct", GatewayHost: "192.0.2.79", HTTPPort: 80,
	})
	var r *pin.Refusal
	if !errors.As(err, &r) || r.Code != "network:unsupported_os" {
		t.Fatalf("want refusal network:unsupported_os, got %v", err)
	}
}

func TestOtherOSProxyApplyPACIsRefusedAsUnsupported(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	err := NewEnforcer().Apply(context.Background(), domain.NetworkPolicy{
		ProxyMode: "pac", GatewayHost: "192.0.2.79", HTTPPort: 80,
	})
	var r *pin.Refusal
	if !errors.As(err, &r) || r.Code != "network:unsupported_os" {
		t.Fatalf("want refusal network:unsupported_os, got %v", err)
	}
}

func TestOtherOSProxyObserveIsNeverDirect(t *testing.T) {
	mode, pacURL, _ := NewEnforcer().Observe(context.Background())
	if mode == "direct" || pacURL != "" {
		t.Fatalf("no proxy is set here, got mode=%q pac=%q", mode, pacURL)
	}
}
