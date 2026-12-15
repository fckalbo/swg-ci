package setup

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func renderD7Source(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	b, err := os.ReadFile(filepath.Join(filepath.Dir(file), "render_d7.go"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func extractFuncBody(src, signature string) string {
	i := strings.Index(src, signature)
	if i < 0 {
		return ""
	}
	rest := src[i:]
	// naive brace match
	start := strings.Index(rest, "{")
	if start < 0 {
		return rest
	}
	depth := 0
	for j := start; j < len(rest); j++ {
		switch rest[j] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return rest[:j+1]
			}
		}
	}
	return rest
}

// W4-HONEST-UI R5: Setup must not display SMTP/SIEM that FullApply does not apply.
func TestRenderAlertsOmitsSmtpAndSiem(t *testing.T) {
	alerts := extractFuncBody(renderD7Source(t), "func renderAlerts")
	if alerts == "" {
		t.Fatal("renderAlerts not found")
	}
	if strings.Contains(alerts, "alerts.smtp") || strings.Contains(alerts, "SMTPHost") {
		t.Fatalf("renderAlerts still shows SMTP host that FullApply does not apply")
	}
	if strings.Contains(alerts, "alerts.siem") || strings.Contains(alerts, "SIEMTarget") {
		t.Fatalf("renderAlerts still shows SIEM target that FullApply does not apply")
	}
}

func TestRenderDirectoryOmitsUrlAndBaseDNDisplay(t *testing.T) {
	dir := extractFuncBody(renderD7Source(t), "func renderDirectory")
	if dir == "" {
		t.Fatal("renderDirectory not found")
	}
	if strings.Contains(dir, "d.Directory.URL") || strings.Contains(dir, "d.Directory.BaseDN") {
		t.Fatalf("renderDirectory still displays Directory URL/BaseDN (FullApply only derives SSO on/off)")
	}
}
