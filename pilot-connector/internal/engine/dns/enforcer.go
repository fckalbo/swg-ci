package dns

import (
	"context"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// Enforcer applies DNS / NRPT desired state (Windows-backed; noop elsewhere).
type Enforcer struct {
	ApplyHook   func(dns domain.DNSPolicy) error
	ObserveHook func() (mode string, err error)
}

func NewEnforcer() *Enforcer {
	e := &Enforcer{}
	e.ApplyHook, e.ObserveHook = platformDNSHooks()
	return e
}

func (e *Enforcer) Observe(ctx context.Context) (mode string, err error) {
	_ = ctx
	if e.ObserveHook == nil {
		return "none", nil
	}
	return e.ObserveHook()
}

func (e *Enforcer) Apply(ctx context.Context, dns domain.DNSPolicy) error {
	_ = ctx
	if e.ApplyHook == nil {
		return nil
	}
	mode := strings.ToLower(strings.TrimSpace(dns.Mode))
	if mode == "" {
		dns.Mode = "none"
	}
	return e.ApplyHook(dns)
}
