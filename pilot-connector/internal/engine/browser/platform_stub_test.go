//go:build !windows && !linux

package browser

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

func TestOtherOSBrowserObserveIsNotOK(t *testing.T) {
	ok, _ := NewEnforcer().Observe(context.Background())
	if ok {
		t.Fatal("no browser policy is written here: Observe must not say ok")
	}
}

func TestOtherOSBrowserApplyIsRefusedAsUnsupported(t *testing.T) {
	err := NewEnforcer().Apply(context.Background(), domain.BrowserPolicy{
		Chrome: map[string]any{"DnsOverHttpsMode": "off"},
	})
	var r *pin.Refusal
	if !errors.As(err, &r) || r.Code != "browser:unsupported_os" {
		t.Fatalf("want refusal browser:unsupported_os, got %v", err)
	}
}

func TestOtherOSBrowserApplyWithNothingAskedIsNoError(t *testing.T) {
	if err := NewEnforcer().Apply(context.Background(), domain.BrowserPolicy{}); err != nil {
		t.Fatalf("nothing asked, nothing refused: %v", err)
	}
}
