package browser

import (
	"context"
	"fmt"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// Enforcer writes Edge/Chrome policy registry values from DesiredState.
type Enforcer struct {
	ApplyHook   func(browser domain.BrowserPolicy) error
	ObserveHook func() (ok bool, err error)
}

func NewEnforcer() *Enforcer {
	e := &Enforcer{}
	e.ApplyHook, e.ObserveHook = platformBrowserHooks()
	return e
}

func (e *Enforcer) Observe(ctx context.Context) (ok bool, err error) {
	_ = ctx
	if e.ObserveHook == nil {
		return true, nil
	}
	return e.ObserveHook()
}

// registryValuesPresent is true when a policy hive has at least one value.
// golang.org/x/sys registry.ReadValueNames(n) returns io.EOF when n is larger
// than the value count; that must not hide existing HKLM keys.
func registryValuesPresent(names []string, err error) bool {
	return len(names) > 0
}

func (e *Enforcer) Apply(ctx context.Context, browser domain.BrowserPolicy) error {
	_ = ctx
	if len(browser.Edge) == 0 && len(browser.Chrome) == 0 && len(browser.Firefox) == 0 && len(browser.Brave) == 0 {
		return nil
	}
	if e.ApplyHook == nil {
		return fmt.Errorf("browser policy apply not supported on this platform")
	}
	return e.ApplyHook(browser)
}
