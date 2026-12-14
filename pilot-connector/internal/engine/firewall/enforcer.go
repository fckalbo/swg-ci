package firewall

import (
	"context"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// Enforcer applies / observes Amastan Windows Firewall anti-bypass rules.
type Enforcer struct {
	ApplyHook   func(desired domain.DesiredState) error
	ObserveHook func() (fingerprint string, err error)
}

func NewEnforcer() *Enforcer {
	e := &Enforcer{}
	e.ApplyHook, e.ObserveHook = platformFirewallHooks()
	return e
}

func (e *Enforcer) Observe(ctx context.Context) (fingerprint string, err error) {
	_ = ctx
	if e.ObserveHook == nil {
		return "", nil
	}
	return e.ObserveHook()
}

func (e *Enforcer) Apply(ctx context.Context, desired domain.DesiredState) error {
	_ = ctx
	if e.ApplyHook == nil {
		return nil
	}
	return e.ApplyHook(desired)
}
