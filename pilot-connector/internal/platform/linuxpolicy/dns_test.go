//go:build linux

package linuxpolicy_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy"
	lt "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/platform/linuxpolicy/linuxpolicytest"
)

// W7-LINUX L2 item 4 (row 11): DNS is intent-only, as on Windows (dns/platform_windows.go): the
// intent is recorded and read back, nothing on the PC is changed, and the record says it was not
// applied (Windows: NRPTApplied=0).

func TestDNSIntentIsRecordedNotApplied(t *testing.T) {
	h, r := lt.New(t)
	before := lt.Snapshot(t, h.Root)
	if got := h.DNSIntent(ctx); got != "none" {
		t.Fatalf("nothing recorded: intent must read none, got %q", got)
	}
	if err := h.RecordDNSIntent(ctx, domain.DNSPolicy{Mode: "nrpt", ResolverHost: "192.0.2.53", ForceApplianceResolver: true}); err != nil {
		t.Fatal(err)
	}
	if got := h.DNSIntent(ctx); got != "nrpt" {
		t.Fatalf("intent read back = %q, want nrpt", got)
	}
	if len(r.Calls) != 0 {
		t.Fatalf("intent only: no command may run, got %v", r.Calls)
	}
	if after := lt.Snapshot(t, h.Root); !reflect.DeepEqual(before, after) {
		t.Fatal("intent only: nothing on the PC may change")
	}
	raw, err := os.ReadFile(filepath.Join(h.StateDir, linuxpolicy.ManifestFile))
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Applied map[string]map[string]any `json:"applied"`
	}
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"mode": "nrpt", "resolver_host": "192.0.2.53", "force_appliance_resolver": true, "applied": false}
	if !reflect.DeepEqual(m.Applied["dns"], want) {
		t.Fatalf("recorded intent = %#v, want %#v", m.Applied["dns"], want)
	}

	if err := h.RecordDNSIntent(ctx, domain.DNSPolicy{Mode: "none"}); err != nil {
		t.Fatal(err)
	}
	if got := h.DNSIntent(ctx); got != "none" {
		t.Fatalf("intent read back = %q, want none", got)
	}
}

func TestDNSIntentThatCannotBeReadIsNotReportedAsAMode(t *testing.T) {
	h, _ := lt.New(t)
	lt.WriteFile(t, h.StateDir, linuxpolicy.ManifestFile, "{not json")
	if got := h.DNSIntent(ctx); got == "none" || got == "nrpt" || got == "adapter" {
		t.Fatalf("an unreadable record must not read as a mode, got %q", got)
	}
}
