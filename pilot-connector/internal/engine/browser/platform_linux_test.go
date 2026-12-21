//go:build linux

package browser

import (
	"context"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 (row 21): the Linux agent writes the browser policy files (P1a refused it as
// browser:unsupported_os until this work). browser_ok is true only when they read back.

func TestLinuxBrowserObserveIsNotOK(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	ok, _ := NewEnforcer().Observe(context.Background())
	if ok {
		t.Fatal("no browser policy was written on this host: Observe must not say ok")
	}
}

func TestLinuxBrowserApplyWritesThePolicyAndObserveReadsItBack(t *testing.T) {
	h, _ := lt.New(t)
	e := NewLinuxEnforcer(h)
	if err := e.Apply(context.Background(), domain.BrowserPolicy{
		Chrome:  map[string]any{"DnsOverHttpsMode": "off"},
		Firefox: map[string]any{"DNSOverHTTPS": `{"Enabled":false,"Locked":true}`},
	}); err != nil {
		t.Fatal(err)
	}
	if got := lt.ReadFile(t, h.Root, "/etc/opt/chrome/policies/managed/amastan.json"); !strings.Contains(got, `"DnsOverHttpsMode": "off"`) {
		t.Fatalf("Chrome policy file = %q", got)
	}
	if ok, err := e.Observe(context.Background()); !ok || err != nil {
		t.Fatalf("after apply observe = %v %v, want ok", ok, err)
	}
}

func TestLinuxBrowserApplyWithNothingAskedIsNoError(t *testing.T) {
	if err := NewEnforcer().Apply(context.Background(), domain.BrowserPolicy{}); err != nil {
		t.Fatalf("nothing asked, nothing refused: %v", err)
	}
}
