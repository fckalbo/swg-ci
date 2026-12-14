package network

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pac"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Enforcer applies PAC/proxy desired state via platform adapter.
type Enforcer struct {
	ApplySystemProxy func(pacFile string, lock bool) error
	ApplyDirectProxy func(net domain.NetworkPolicy) error
	ReadSystemProxy  func() (mode, pacURL string, err error)
}

func NewEnforcer() *Enforcer {
	e := &Enforcer{}
	e.ApplySystemProxy, e.ApplyDirectProxy, e.ReadSystemProxy = platformProxyHooks()
	return e
}

func (e *Enforcer) Observe(ctx context.Context) (proxyMode, pacURL string, err error) {
	_ = ctx
	if e.ReadSystemProxy == nil {
		return "unknown", "", nil
	}
	return e.ReadSystemProxy()
}

func (e *Enforcer) Apply(ctx context.Context, net domain.NetworkPolicy) error {
	_ = ctx
	mode := strings.ToLower(strings.TrimSpace(net.ProxyMode))
	if mode == "direct" {
		removeLeftoverPACFile()
		if e.ApplyDirectProxy == nil {
			return nil
		}
		return e.ApplyDirectProxy(net)
	}
	if mode == "" || mode == "none" {
		return nil
	}
	pacPath := filepath.Join(state.Dir(), "proxy.pac")
	content := net.PACContent
	if content == "" {
		content = pac.Build(pac.Profile{
			GatewayHost: net.GatewayHost,
			HTTPPort:    net.HTTPPort,
			HTTPSPort:   net.HTTPSPort,
			BypassList:  net.Bypass,
			SourceURL:   net.PACURL,
		})
	}
	if err := os.MkdirAll(state.Dir(), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(pacPath, []byte(content), 0o644); err != nil {
		return err
	}
	if e.ApplySystemProxy != nil {
		return e.ApplySystemProxy(pacPath, net.LockUserChanges)
	}
	return nil
}

func leftoverPACPath() string {
	return filepath.Join(state.Dir(), "proxy.pac")
}

// RemoveLeftoverPACFile deletes stateDir/proxy.pac. Used when desired is direct
// even if AutoConfigURL is already empty (no proxy_drift).
func RemoveLeftoverPACFile() {
	err := os.Remove(leftoverPACPath())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		_ = err
	}
}

func removeLeftoverPACFile() { RemoveLeftoverPACFile() }
