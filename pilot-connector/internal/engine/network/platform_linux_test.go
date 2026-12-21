//go:build linux

package network

import (
	"context"
	"errors"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2: the Linux agent sets the machine-wide direct proxy (P1a refused it as
// network:unsupported_os until this work). PAC stays refused: the frozen baseline is direct only.

func TestLinuxProxyApplyDirectSetsTheProxyAndObserveReadsItBack(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	h, _ := lt.New(t)
	lt.WriteFile(t, h.Root, "/etc/environment", "PATH=\"/usr/bin:/bin\"\n")
	e := NewLinuxEnforcer(h)
	mode, _, _ := e.Observe(context.Background())
	if mode == "direct" {
		t.Fatal("nothing applied yet: observe must not say direct")
	}
	if err := e.Apply(context.Background(), domain.NetworkPolicy{
		ProxyMode: "direct", GatewayHost: "192.0.2.79", HTTPPort: 80, LockUserChanges: true,
	}); err != nil {
		t.Fatal(err)
	}
	mode, pacURL, err := e.Observe(context.Background())
	if err != nil || mode != "direct" || pacURL != "" {
		t.Fatalf("after apply observe = %q %q %v, want direct", mode, pacURL, err)
	}
}

func TestLinuxProxyApplyPACIsRefusedAsUnsupported(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	err := NewEnforcer().Apply(context.Background(), domain.NetworkPolicy{
		ProxyMode: "pac", GatewayHost: "192.0.2.79", HTTPPort: 80,
	})
	var r *pin.Refusal
	if !errors.As(err, &r) || r.Code != "network:unsupported_os" {
		t.Fatalf("want refusal network:unsupported_os, got %v", err)
	}
}

func TestLinuxProxyObserveIsNeverDirect(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	mode, pacURL, _ := NewEnforcer().Observe(context.Background())
	if mode == "direct" || pacURL != "" {
		t.Fatalf("nothing was applied on this host, got mode=%q pac=%q", mode, pacURL)
	}
}
