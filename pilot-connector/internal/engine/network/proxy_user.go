package network

import (
	"fmt"
	"strings"
)

// UserProxyPlan is the HKCU mutation derived from an explicit IPC payload.
type UserProxyPlan struct {
	Mode            string
	SetAutoConfig   bool
	AutoConfigURL   string
	ClearAutoConfig bool
	SetProxyServer  bool
	ProxyServer     string
	Bypass          string
}

// PlanProxyForCurrentUser never invents a lab gateway.
// Frozen baseline (2026-10-25): pac/system are hard-rejected — live path is direct|.79:80.
func PlanProxyForCurrentUser(mode, pacPath, directGateway, bypass string) (UserProxyPlan, error) {
	mode = strings.ToLower(strings.TrimSpace(mode))
	_ = strings.TrimSpace(pacPath) // intentionally unused; PAC apply removed
	gw := strings.TrimSpace(directGateway)
	by := strings.TrimSpace(bypass)
	switch mode {
	case "system", "pac":
		return UserProxyPlan{}, fmt.Errorf("proxy_mode %q rejected: frozen baseline requires direct|none (no PAC)", mode)
	case "direct":
		plan := UserProxyPlan{Mode: mode, ClearAutoConfig: true}
		if gw != "" {
			plan.SetProxyServer = true
			plan.ProxyServer = gw
			plan.Bypass = by
		}
		return plan, nil
	case "none", "":
		return UserProxyPlan{Mode: mode, ClearAutoConfig: true}, nil
	default:
		return UserProxyPlan{}, fmt.Errorf("unknown proxy_mode %q", mode)
	}
}
