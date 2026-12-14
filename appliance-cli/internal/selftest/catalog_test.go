package selftest

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSidecarProbeCatalogMatchesGoldenJSON(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("sidecar_probe_catalog.json"))
	if err != nil {
		t.Fatal(err)
	}
	var golden []Check
	if err := json.Unmarshal(raw, &golden); err != nil {
		t.Fatal(err)
	}
	if len(golden) != len(sidecarProbeCatalog) {
		t.Fatalf("catalog length: golden=%d embedded=%d", len(golden), len(sidecarProbeCatalog))
	}
	for i := range golden {
		if golden[i].ID != sidecarProbeCatalog[i].ID || golden[i].Title != sidecarProbeCatalog[i].Title {
			t.Fatalf("catalog[%d]: golden=%+v embedded=%+v", i, golden[i], sidecarProbeCatalog[i])
		}
	}
}

func TestReconcileKeepsExtraChecksAndReportedFail(t *testing.T) {
	cs := reconcileProbeChecks([]Check{
		{ID: "ST-09", Title: "Licence valid", Status: Fail, Detail: "expired"},
		{ID: "ST-99", Title: "Future check", Status: Fail, Detail: "not implemented"},
	})
	if len(cs) != len(sidecarProbeCatalog)+1 {
		t.Fatalf("want %d checks, got %d", len(sidecarProbeCatalog)+1, len(cs))
	}
	var st09, st99 *Check
	for i := range cs {
		switch cs[i].ID {
		case "ST-09":
			st09 = &cs[i]
		case "ST-99":
			st99 = &cs[i]
		}
	}
	if st09 == nil || st09.Status != Fail || st09.Detail != "expired" {
		t.Fatalf("ST-09 fail not preserved: %+v", st09)
	}
	if st99 == nil || st99.Status != Fail {
		t.Fatalf("ST-99 extra not preserved: %+v", st99)
	}
}
