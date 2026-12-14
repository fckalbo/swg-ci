package console

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/buildinfo"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/status"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	"github.com/mattn/go-runewidth"
)

const fixtureHostname = "swg01.example.test"

func TestRenderHomeGolden(t *testing.T) {
	modes := []struct {
		name string
		mode ui.ColorMode
		lang ui.Lang
	}{
		{"truecolor_en", ui.ColorTrue, ui.LangEN},
		{"ansi16_en", ui.ColorANSI16, ui.LangEN},
		{"nocolor_en", ui.ColorNone, ui.LangEN},
		{"truecolor_fr", ui.ColorTrue, ui.LangFR},
	}
	outputs := make(map[string]string, len(modes))
	for _, tc := range modes {
		t.Run(tc.name, func(t *testing.T) {
			cat, err := ui.LoadCatalog(tc.lang)
			if err != nil {
				t.Fatal(err)
			}
			theme := ui.NewThemeForMode(tc.mode)
			ctx := fixtureContext(t)
			got := RenderScreen(theme, cat, ctx, ViewState{
				Page: PageHome, Selected: 1,
				Lock: sessionlock.DisplaySnapshot{Locked: true},
			})
			outputs[tc.name] = got
			assertScreenRows(t, got, ui.MinRows)
			assertConsoleHomeLayout(t, got, cat)
			assertFrameBorders(t, got)

			path := filepath.Join("testdata", "console_home_"+tc.name+".golden")
			if os.Getenv("UPDATE_GOLDEN") != "" {
				if err := os.MkdirAll("testdata", 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("missing golden %s (run UPDATE_GOLDEN=1 go test ./internal/console/...): %v", path, err)
			}
			if string(want) != got {
				t.Fatalf("golden mismatch %s (%d bytes got, %d want)", path, len(got), len(want))
			}
		})
	}
	if t.Failed() {
		return
	}
	if outputs["truecolor_en"] == outputs["ansi16_en"] || outputs["truecolor_en"] == outputs["nocolor_en"] {
		t.Fatal("EN goldens for colour modes must differ")
	}
}

func TestMenuNavigationPages(t *testing.T) {
	cat := ui.DefaultCatalog()
	theme := ui.NewThemeForMode(ui.ColorNone)
	ctx := fixtureContext(t)

	statusView := RenderScreen(theme, cat, ctx, ViewState{Page: PageStatusDetail})
	if !strings.Contains(statusView, "Layout:") {
		t.Fatalf("status detail missing layout line")
	}
	st := RenderScreen(theme, cat, ctx, ViewState{Page: PageSelfTest, SelfTest: SelfTestView{Running: true}})
	if !strings.Contains(st, cat.T("console.selftest.running")) {
		t.Fatalf("missing self-test running banner")
	}
}

func TestRunOnceNonTTY(t *testing.T) {
	root := t.TempDir()
	writeRuntimeEnv(t, root)
	var stdout, stderr bytes.Buffer
	code := Run([]string{"--once", "--root", root, "--no-color", "--state-dir", filepath.Join(root, "st")}, &stdout, &stderr)
	if code != 0 || stderr.Len() > 0 {
		t.Fatalf("code=%d stderr=%q", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "AMASTAN") {
		t.Fatalf("stdout missing brand: %q", stdout.String())
	}
}

func TestRunRejectsUnexpectedArgs(t *testing.T) {
	var stderr bytes.Buffer
	code := Run([]string{"--once", "extra"}, &bytes.Buffer{}, &stderr)
	if code != 2 {
		t.Fatalf("want exit 2, got %d", code)
	}
}

func TestRefreshIntervalDefault(t *testing.T) {
	var stderr bytes.Buffer
	opts, err := parseArgs([]string{"--once", "--root", "/tmp"}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if opts.Refresh != defaultRefresh {
		t.Fatalf("refresh %s want %s", opts.Refresh, defaultRefresh)
	}
}

func TestCollectContextUsesRuntimeLabels(t *testing.T) {
	root := t.TempDir()
	writeRuntimeEnv(t, root)
	deps := fixtureConsoleDeps(t, root)
	ctx := CollectContext(root, filepath.Join(root, "st"), deps, nil)
	if ctx.AdminUIURL != "https://swg.example.test:8443" {
		t.Fatalf("admin url %q", ctx.AdminUIURL)
	}
	if ctx.Hostname != fixtureHostname {
		t.Fatalf("hostname %q", ctx.Hostname)
	}
}

func fixtureContext(t *testing.T) DisplayContext {
	t.Helper()
	root := t.TempDir()
	writeRuntimeEnv(t, root)
	return CollectContext(root, filepath.Join(root, "st"), fixtureConsoleDeps(t, root), nil)
}

func fixtureConsoleDeps(t *testing.T, root string) Dependencies {
	t.Helper()
	return Dependencies{
		Status:   fixtureStatusDepsFull(t, root),
		Hostname: func() string { return fixtureHostname },
		HookExec: true,
		// Same file goblin-render-env writes (scripts/goblin/render-appliance-env.sh).
		GoblinEnvPath: writeGoblinEnv(t, root, "GOBLIN_MAX_SESSIONS=10\n"),
	}
}

func writeGoblinEnv(t *testing.T, root, body string) string {
	t.Helper()
	p := filepath.Join(root, "goblin-appliance.env")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func fixtureStatusDepsFull(t *testing.T, root string) status.Dependencies {
	t.Helper()
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	reportTime := now.Add(-2 * time.Hour)
	selftestJSON := `{"version":1,"started_at":"` + reportTime.Format(time.RFC3339Nano) + `","duration_ms":100,"layout":"standard","summary":{"pass":17,"warn":1,"fail":0,"skip":0},"checks":[{"id":"ST-09","status":"pass","detail":"active"}]}`
	stateDir := filepath.Join(root, "st")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(stateDir, "last.json"), []byte(selftestJSON), 0o644); err != nil {
		t.Fatal(err)
	}
	return status.Dependencies{
		Now: func() time.Time { return now },
		LoadRuntimeEnv: func(string) (map[string]string, string) {
			return map[string]string{
				"SWG_LAYOUT":      "standard",
				"SWG_MGMT_IP":     "192.168.122.78",
				"SWG_DATA_IP":     "192.168.122.79",
				"SWG_PACK":        "community-standard",
				"SWG_ADMIN_FQDN":  "swg.example.test",
				"ADMIN_UI_SCHEME": "https",
				// fullapply.go runtime-set: the licence/pack seat cap.
				"GOBLIN_LICENCE_MAX_SESSIONS": "10",
			}, filepath.Join(root, "runtime.env")
		},
		Exec: func(name string, args ...string) ([]byte, error) {
			if name == "docker" {
				return []byte(strings.Repeat("svc\tUp 1 hour (healthy)\n", 31)), nil
			}
			return nil, errors.New("unexpected")
		},
		ReadFile: func(path string) ([]byte, error) {
			switch path {
			case "/proc/loadavg":
				return []byte("0.64 0.50 0.40 2/1000 100\n"), nil
			case "/proc/meminfo":
				return []byte("MemTotal:       16000000 kB\nMemAvailable:    9400000 kB\n"), nil
			case "/proc/uptime":
				return []byte("280800.0 1000.0\n"), nil
			case buildinfo.ImagePolicyPath: // as 01-install-amastan-host.sh writes it
				return []byte("ssh_policy=breakglass\nimage_dev=false\namastan_version=r1-rc14\ngit_ref=0123abc\n"), nil
			default:
				if data, err := os.ReadFile(path); err == nil {
					return data, nil
				}
				return nil, errors.New("not found")
			}
		},
		Statfs: func(string) (float64, error) { return 12, nil },
		NumCPU: func() int { return 8 },
	}
}

func writeRuntimeEnv(t *testing.T, root string) {
	t.Helper()
	body := "SWG_LAYOUT=standard\nSWG_MGMT_IP=192.168.122.78\nSWG_DATA_IP=192.168.122.79\n" +
		"SWG_PACK=community-standard\nSWG_ADMIN_FQDN=swg.example.test\nADMIN_UI_SCHEME=https\n" +
		"GOBLIN_LICENCE_MAX_SESSIONS=10\n"
	if err := os.WriteFile(filepath.Join(root, "runtime.env"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func assertScreenRows(t *testing.T, s string, rows int) {
	t.Helper()
	lines := strings.Split(s, "\n")
	if len(lines) != rows {
		t.Fatalf("row count %d want %d", len(lines), rows)
	}
}

func assertConsoleHomeLayout(t *testing.T, raw string, cat *ui.Catalog) {
	t.Helper()
	plain := stripANSI(raw)
	if !strings.Contains(plain, cat.T("console.menu_heading")) {
		t.Fatalf("missing menu heading")
	}
	if !strings.Contains(plain, cat.T("console.locked.line1")) {
		t.Fatalf("missing locked banner")
	}
	if !strings.Contains(plain, "192.168.122.78") || !strings.Contains(plain, "192.168.122.79") {
		t.Fatalf("missing plane IPs")
	}
	if strings.Contains(plain, fixtureHostname) {
		return
	}
	t.Fatalf("missing fixture hostname %q", fixtureHostname)
}

func assertFrameBorders(t *testing.T, raw string) {
	t.Helper()
	lines := strings.Split(stripANSI(raw), "\n")
	for row := 1; row <= 22 && row < len(lines); row++ {
		line := lines[row]
		if runewidth.StringWidth(line) < ui.MinCols {
			t.Fatalf("row %d too short: %q", row, line)
		}
		lc := displayCellAt(line, 0)
		rc := displayCellAt(line, ui.MinCols-1)
		if !isLeftBorder(lc) || !isRightBorder(rc) {
			t.Fatalf("row %d border broken: %q (L=%q R=%q)", row, line, string(lc), string(rc))
		}
	}
}

func isLeftBorder(r rune) bool  { return r == '│' || r == '├' }
func isRightBorder(r rune) bool { return r == '│' || r == '┤' }

func displayCellAt(line string, col int) rune {
	x := 0
	for _, r := range line {
		if x == col {
			return r
		}
		w := runewidth.RuneWidth(r)
		if w < 1 {
			continue
		}
		x += w
	}
	return 0
}

func stripANSI(s string) string {
	var b strings.Builder
	i := 0
	for i < len(s) {
		if s[i] == '\x1b' && i+1 < len(s) && s[i+1] == '[' {
			i += 2
			for i < len(s) && !((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
				i++
			}
			i++
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
