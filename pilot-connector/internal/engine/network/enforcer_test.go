package network

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

func TestApplyDirectClearsPACOnObserve(t *testing.T) {
	mode, pac := "pac", "file:///C:/ProgramData/AI-SWG/pilot/proxy.pac"
	e := &Enforcer{
		ApplyDirectProxy: func(net domain.NetworkPolicy) error {
			if net.ProxyMode != "direct" {
				t.Fatalf("mode=%s", net.ProxyMode)
			}
			mode, pac = "direct", ""
			return nil
		},
		ReadSystemProxy: func() (string, string, error) { return mode, pac, nil },
	}
	if err := e.Apply(context.Background(), domain.NetworkPolicy{
		ProxyMode: "direct", GatewayHost: "192.168.122.79", HTTPPort: 80,
	}); err != nil {
		t.Fatal(err)
	}
	gotMode, gotPAC, err := e.Observe(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if gotMode != "direct" || gotPAC != "" {
		t.Fatalf("after apply got mode=%s pac=%q", gotMode, gotPAC)
	}
}

func TestApplyDirectRemovesLeftoverPACFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("PILOT_STATE_DIR", dir)
	pacPath := filepath.Join(dir, "proxy.pac")
	if err := os.WriteFile(pacPath, []byte("FindProxyForURL=direct"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := &Enforcer{
		ApplyDirectProxy: func(domain.NetworkPolicy) error { return nil },
	}
	if err := e.Apply(context.Background(), domain.NetworkPolicy{
		ProxyMode: "direct", GatewayHost: "192.168.122.79", HTTPPort: 80,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(pacPath); !os.IsNotExist(err) {
		t.Fatalf("leftover PAC still present: %v", err)
	}
	if err := e.Apply(context.Background(), domain.NetworkPolicy{ProxyMode: "direct"}); err != nil {
		t.Fatal(err)
	}
}
