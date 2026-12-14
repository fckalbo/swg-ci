package console

import (
	"errors"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/edition"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/status"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

func TestHealthSummaryColors(t *testing.T) {
	cat := ui.DefaultCatalog()
	ok := status.Field[status.ServiceCounts]{
		Status: status.FieldOK,
		Value:  &status.ServiceCounts{Total: 5, Running: 5},
	}
	_, text, kind := healthSummary(cat, ok)
	if kind != 0 || !strings.Contains(text, "5") {
		t.Fatalf("ok: kind=%d text=%q", kind, text)
	}

	restart := status.Field[status.ServiceCounts]{
		Status: status.FieldOK,
		Value:  &status.ServiceCounts{Total: 5, Running: 4, Restarting: 1},
	}
	_, text, kind = healthSummary(cat, restart)
	if kind != 1 || !strings.Contains(text, "1") {
		t.Fatalf("restarting: kind=%d text=%q", kind, text)
	}

	bad := status.Field[status.ServiceCounts]{
		Status: status.FieldOK,
		Value:  &status.ServiceCounts{Total: 5, Running: 3, Unhealthy: 1, Stopped: 1},
	}
	_, text, kind = healthSummary(cat, bad)
	if kind != 2 || !strings.Contains(text, "unhealthy") {
		t.Fatalf("bad: kind=%d text=%q", kind, text)
	}

	stoppedOnly := status.Field[status.ServiceCounts]{
		Status: status.FieldOK,
		Value:  &status.ServiceCounts{Total: 3, Running: 1, Stopped: 2},
	}
	_, text, kind = healthSummary(cat, stoppedOnly)
	if kind != 2 || !strings.Contains(text, "2 stopped") {
		t.Fatalf("stopped: kind=%d text=%q", kind, text)
	}
}

func TestAdminUIURLFQDN(t *testing.T) {
	env := map[string]string{
		"ADMIN_UI_SCHEME": "https",
		"SWG_ADMIN_FQDN":  "swg.example.test",
	}
	report := status.Report{}
	got := adminUIURL(env, report)
	// B6.1: HTTPS Admin UI is published on :8443 (compose/admin-ui-https.yml), not :8080.
	if got != "https://swg.example.test:8443" {
		t.Fatalf("got %q want https://swg.example.test:8443", got)
	}
}

// Setup always writes ADMIN_UI_SCHEME=https; a runtime.env without the key is https too.
func TestAdminUIURLDefaultsToHTTPS8443(t *testing.T) {
	ip := "192.168.122.78"
	report := status.Report{ManagementIP: status.Field[string]{Status: status.FieldOK, Value: &ip}}
	if got := adminUIURL(map[string]string{}, report); got != "https://192.168.122.78:8443" {
		t.Fatalf("got %q", got)
	}
}

func TestAdminUIURLMgmtFallback(t *testing.T) {
	ip := "192.168.122.78"
	report := status.Report{
		ManagementIP: status.Field[string]{Status: status.FieldOK, Value: &ip},
		DataIP:       status.Field[string]{Status: status.FieldOK, Value: strPtr("198.51.100.10")},
	}
	got := adminUIURL(map[string]string{"ADMIN_UI_SCHEME": "http"}, report) // HTTP hatch keeps :8080
	if got != "http://192.168.122.78:8080" {
		t.Fatalf("got %q want mgmt :8080", got)
	}
	if strings.Contains(got, "198.51") {
		t.Fatal("must not use data IP")
	}
}

func TestLongIPsOnHomeScreen(t *testing.T) {
	cat := ui.DefaultCatalog()
	theme := ui.NewThemeForMode(ui.ColorNone)
	mgmt := "192.168.122.78"
	data := "192.168.122.79"
	ctx := DisplayContext{
		Hostname: "swg01.test",
		Report: status.Report{
			ManagementIP: status.Field[string]{Status: status.FieldOK, Value: &mgmt},
			DataIP:       status.Field[string]{Status: status.FieldOK, Value: &data},
			Services: status.Field[status.ServiceCounts]{
				Status: status.FieldOK,
				Value:  &status.ServiceCounts{Total: 1, Running: 1},
			},
			SelfTest: status.Field[status.SelfTestSummary]{Status: status.FieldUnavailable},
			Version:  status.Field[string]{Status: status.FieldUnavailable},
		},
		PackSummary: "lite · Lite",
	}
	got := RenderScreen(theme, cat, ctx, ViewState{Page: PageHome, Selected: 1})
	plain := stripANSI(got)
	for _, line := range strings.Split(plain, "\n") {
		if strings.Contains(line, "192.168.122.79") && strings.Contains(line, "…") {
			t.Fatalf("data IP line must not be ellipsized: %q", line)
		}
	}
	if !strings.Contains(plain, "192.168.122.79") {
		t.Fatal("missing data IP")
	}
}

func TestPackLineFormat(t *testing.T) {
	line := packLine(map[string]string{"SWG_PACK": "lite"}, status.Report{
		Layout: status.Field[string]{Status: status.FieldOK, Value: strPtr("lite")},
	})
	if line != "lite · Lite" {
		t.Fatalf("pack line %q", line)
	}
}

func strPtr(s string) *string { return &s }

func TestEditionLabel(t *testing.T) {
	if got := editionLabel(edition.Community); got != "Amastan Community" {
		t.Fatalf("community: %q", got)
	}
	if got := editionLabel(edition.Lite); got != "Amastan Lite" {
		t.Fatalf("lite: %q", got)
	}
}

func TestFinishedInitJobsAreNotAFault(t *testing.T) {
	_, _, kind := healthSummary(nil, status.Field[status.ServiceCounts]{
		Status: status.FieldOK,
		Value:  &status.ServiceCounts{Total: 30, Running: 26, Completed: 4},
	})
	if kind != 0 {
		t.Fatalf("health colour %d for finished init jobs, want green", kind)
	}
}

func TestCollectContextHermeticHostname(t *testing.T) {
	root := t.TempDir()
	deps := Dependencies{
		Status: fixtureStatusDeps(t, root),
		Hostname: func() string {
			return "fixture-hostname"
		},
	}
	ctx := CollectContext(root, "", deps, nil)
	if ctx.Hostname != "fixture-hostname" {
		t.Fatalf("hostname %q", ctx.Hostname)
	}
}

func fixtureStatusDeps(t *testing.T, root string) status.Dependencies {
	t.Helper()
	return status.Dependencies{
		Now: func() time.Time { return time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC) },
		LoadRuntimeEnv: func(string) (map[string]string, string) {
			return map[string]string{
				"SWG_LAYOUT":      "standard",
				"SWG_MGMT_IP":     "192.0.2.10",
				"SWG_DATA_IP":     "198.51.100.10",
				"SWG_PACK":        "community-standard",
				"SWG_ADMIN_FQDN":  "swg.example.test",
				"ADMIN_UI_SCHEME": "https",
			}, "runtime.env"
		},
		Exec: func(string, ...string) ([]byte, error) {
			return []byte("svc\tUp (healthy)\n"), nil
		},
		ReadFile: func(path string) ([]byte, error) {
			if path == "/proc/uptime" {
				return []byte("100 0\n"), nil
			}
			return nil, errors.New("not found")
		},
		Statfs: func(string) (float64, error) { return 10, nil },
		NumCPU: func() int { return 4 },
	}
}
