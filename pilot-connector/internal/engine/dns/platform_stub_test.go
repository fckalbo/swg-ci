//go:build !windows && !linux

package dns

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

func TestOtherOSDNSApplyIsRefusedAsUnsupported(t *testing.T) {
	err := NewEnforcer().Apply(context.Background(), domain.DNSPolicy{Mode: "nrpt", ResolverHost: "192.0.2.53"})
	var r *pin.Refusal
	if !errors.As(err, &r) || r.Code != "dns:unsupported_os" {
		t.Fatalf("want refusal dns:unsupported_os, got %v", err)
	}
}

func TestOtherOSDNSObserveNeverMatchesAnAskedMode(t *testing.T) {
	mode, _ := NewEnforcer().Observe(context.Background())
	if mode == "nrpt" || mode == "adapter" {
		t.Fatalf("Observe must not report a mode the agent never set, got %q", mode)
	}
}
