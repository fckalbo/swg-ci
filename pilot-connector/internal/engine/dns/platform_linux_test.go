//go:build linux

package dns

import (
	"context"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 (row 11): DNS is intent-only on Linux, as on Windows: the intent is recorded and read
// back, nothing is applied (P1a refused it as dns:unsupported_os until this work).

func TestLinuxDNSApplyRecordsIntentOnly(t *testing.T) {
	h, r := lt.New(t)
	e := NewLinuxEnforcer(h)
	if err := e.Apply(context.Background(), domain.DNSPolicy{Mode: "nrpt", ResolverHost: "192.0.2.53"}); err != nil {
		t.Fatal(err)
	}
	if mode, _ := e.Observe(context.Background()); mode != "nrpt" {
		t.Fatalf("observe = %q, want the recorded intent nrpt", mode)
	}
	if len(r.Calls) != 0 {
		t.Fatalf("intent only: no command may run, got %v", r.Calls)
	}
}

func TestLinuxDNSObserveNeverMatchesAnAskedMode(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	mode, _ := NewEnforcer().Observe(context.Background())
	if mode == "nrpt" || mode == "adapter" {
		t.Fatalf("Observe must not report a mode the agent never recorded, got %q", mode)
	}
}
