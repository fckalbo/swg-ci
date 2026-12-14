package setup

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/mattn/go-runewidth"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

var ansi16SGR = regexp.MustCompile(`\x1b\[(?:3[0-7]|9[0-7]|4[0-7])(?:;(?:3[0-7]|9[0-7]|4[0-7]))*m`)

func TestPackView80ColsShowsDisk(t *testing.T) {
	hw := GoldenHardware()
	cat, err := ui.LoadCatalog(ui.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	theme := ui.NewThemeForModeGlyphs(ui.ColorNone, false)
	got := Render(theme, cat, hw, GoldenDraft(hw), ViewState{Step: StepPack, PackIndex: 0})
	assertScreenRows(t, got)
	if !strings.Contains(got, "80 GB") {
		t.Fatalf("pack needs must show 80 GB disk at 80 cols\n%s", got)
	}
	if !strings.Contains(got, "392 GB") {
		t.Fatalf("server disk should appear on pack view\n%s", got)
	}
	assertSetupFooterIntact(t, got)
}

func TestNetworkFooterNotOverlapped(t *testing.T) {
	hw := GoldenHardware()
	cat, _ := ui.LoadCatalog(ui.LangEN)
	theme := ui.NewThemeForModeGlyphs(ui.ColorNone, true)
	got := Render(theme, cat, hw, GoldenDraft(hw), DefaultView(StepNetwork))
	assertScreenRows(t, got)
	lines := strings.Split(got, "\n")
	if strings.Contains(lines[ui.MinRows-2], "F5") {
		t.Fatalf("F5 must not be on footer row:\n%s", lines[ui.MinRows-2])
	}
	if !strings.Contains(lines[ui.MinRows-3], "F5") {
		t.Fatalf("network probe hint must be above footer\n%s", got)
	}
	assertSetupFooterIntact(t, got)
}

func assertSetupFooterIntact(t *testing.T, s string) {
	t.Helper()
	lines := strings.Split(s, "\n")
	if len(lines) < ui.MinRows {
		t.Fatal("short screen")
	}
	footer := lines[ui.MinRows-2]
	if !strings.Contains(footer, "Next ›") {
		t.Fatalf("footer missing the Next button: %q", footer)
	}
	if strings.Contains(footer, "acknowledge failed checksck") {
		t.Fatalf("corrupt footer overlap: %q", footer)
	}
}

func TestWelcomeBelowLiteMinimum8GiB(t *testing.T) {
	hw := Hardware{CPUCores: 4, RAMGiB: 8, DiskGiB: 80, HasGPU: false}
	cat, err := ui.LoadCatalog(ui.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	theme := ui.NewThemeForModeGlyphs(ui.ColorNone, true)
	got := Render(theme, cat, hw, GoldenDraft(hw), DefaultView(StepWelcome))
	assertScreenRows(t, got)
	if !strings.Contains(got, "below the Community Lite") {
		t.Fatalf("welcome on 8 GiB must show below-minimum message\n%s", got)
	}
	if !strings.Contains(got, "minimum (12 GB RAM)") {
		t.Fatalf("welcome on 8 GiB must show RAM line untruncated\n%s", got)
	}
	if strings.Contains(got, "Suggested layout:") {
		t.Fatal("welcome on 8 GiB must not show Suggested layout")
	}

	name := filepath.Join("testdata", "setup_welcome_belowmin_8g_nocolor_en.golden")
	if os.Getenv("UPDATE_GOLDEN") != "" {
		_ = os.MkdirAll("testdata", 0o755)
		if err := os.WriteFile(name, []byte(got), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(name)
	if err != nil {
		t.Fatalf("missing golden %s (UPDATE_GOLDEN=1 go test ./internal/setup/... -run TestWelcomeBelowLiteMinimum8GiB)", name)
	}
	if string(want) != got {
		t.Fatalf("golden mismatch %s", name)
	}
}

func TestGoldenSetupSteps(t *testing.T) {
	hw := GoldenHardware()
	d := GoldenDraft(hw)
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
	steps := []int{
		StepWelcome, StepLanguage, StepPack, StepAgreement, StepLicence,
		StepNetwork, StepNameTime, StepAccounts, StepCertificates, StepStorage,
		StepDirectory, StepAlerts, StepTraffic,
	}
	for _, step := range steps {
		vs := DefaultView(step)
		for _, tc := range modes {
			name := filepath.Join("testdata", "setup_"+stepName(step)+"_"+tc.name+".golden")
			t.Run(name, func(t *testing.T) {
				cat, err := ui.LoadCatalog(tc.lang)
				if err != nil {
					t.Fatal(err)
				}
				if tc.lang == ui.LangFR {
					d.Lang = ui.LangFR
				} else {
					d.Lang = ui.LangEN
				}
				// The Language step highlights the row the arrows move, which the
				// model starts from the saved language (langChoiceFor).
				vs.LangChoice = langChoiceFor(d)
				theme := ui.NewThemeForModeGlyphs(tc.mode, true)
				got := Render(theme, cat, hw, d, vs)
				assertScreenRows(t, got)
				assertColorEncoding(t, tc.mode, got)

				if os.Getenv("UPDATE_GOLDEN") != "" {
					_ = os.MkdirAll("testdata", 0o755)
					if err := os.WriteFile(name, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
					return
				}
				want, err := os.ReadFile(name)
				if err != nil {
					t.Fatalf("missing golden %s (UPDATE_GOLDEN=1 go test ./internal/setup/...)", name)
				}
				if string(want) != got {
					t.Fatalf("golden mismatch %s", name)
				}
			})
		}
	}
}

func TestGoldenAgreementAccountsASCII(t *testing.T) {
	hw := GoldenHardware()
	d := GoldenDraft(hw)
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
	steps := []int{StepAgreement, StepAccounts}
	for _, step := range steps {
		vs := DefaultView(step)
		for _, tc := range modes {
			name := filepath.Join("testdata", "setup_"+stepName(step)+"_"+tc.name+"_ascii.golden")
			t.Run(name, func(t *testing.T) {
				cat, err := ui.LoadCatalog(tc.lang)
				if err != nil {
					t.Fatal(err)
				}
				if tc.lang == ui.LangFR {
					d.Lang = ui.LangFR
				} else {
					d.Lang = ui.LangEN
				}
				theme := ui.NewThemeForModeGlyphs(tc.mode, false)
				got := Render(theme, cat, hw, d, vs)
				assertScreenRows(t, got)
				if strings.Contains(got, "[✓]") || strings.Contains(got, "▸") {
					t.Fatal("ASCII golden must not contain UTF-8 glyphs")
				}

				if os.Getenv("UPDATE_GOLDEN") != "" {
					_ = os.MkdirAll("testdata", 0o755)
					if err := os.WriteFile(name, []byte(got), 0o644); err != nil {
						t.Fatal(err)
					}
					return
				}
				want, err := os.ReadFile(name)
				if err != nil {
					t.Fatalf("missing golden %s (UPDATE_GOLDEN=1 go test ./internal/setup/... -run TestGoldenAgreementAccountsASCII)", name)
				}
				if string(want) != got {
					t.Fatalf("golden mismatch %s", name)
				}
			})
		}
	}
}

func stepName(step int) string {
	switch step {
	case StepWelcome:
		return "welcome"
	case StepLanguage:
		return "language"
	case StepPack:
		return "pack"
	case StepAgreement:
		return "agreement"
	case StepLicence:
		return "licence"
	case StepNetwork:
		return "network"
	case StepNameTime:
		return "nametime"
	case StepAccounts:
		return "accounts"
	case StepCertificates:
		return "certificates"
	case StepStorage:
		return "storage"
	case StepDirectory:
		return "directory"
	case StepAlerts:
		return "alerts"
	case StepTraffic:
		return "traffic"
	default:
		return "unknown"
	}
}

func assertScreenRows(t *testing.T, s string) {
	t.Helper()
	lines := strings.Split(s, "\n")
	if len(lines) != ui.MinRows {
		t.Fatalf("row count %d want %d", len(lines), ui.MinRows)
	}
}

func assertColorEncoding(t *testing.T, mode ui.ColorMode, s string) {
	t.Helper()
	switch mode {
	case ui.ColorTrue:
		if !strings.Contains(s, "38;2;") {
			t.Fatal("truecolor output must contain 38;2; SGR")
		}
	case ui.ColorANSI16:
		if strings.Contains(s, "38;2;") {
			t.Fatal("ansi16 must not use 38;2;")
		}
		if !ansi16SGR.MatchString(s) {
			t.Fatal("ansi16 must contain SGR codes")
		}
	case ui.ColorNone:
		if strings.Contains(s, "\x1b") {
			t.Fatal("nocolor must not contain ESC")
		}
	}
}

func TestNetworkIssueDoesNotOverwriteKeyHint(t *testing.T) {
	hw := Hardware{CPUCores: 4, RAMGiB: 36, DiskGiB: 86, NICs: []string{"enp0s2", "enp0s3"}}
	cat, err := ui.LoadCatalog(ui.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	theme := ui.NewThemeForModeGlyphs(ui.ColorNone, false)
	d := FreshDraft(hw, ui.LangEN)
	got := Render(theme, cat, hw, d, ViewState{Step: StepNetwork})
	lines := strings.Split(got, "\n")
	hint := lines[formHintRow]
	if !strings.Contains(hint, "Ctrl+A") {
		t.Fatalf("key hint row overwritten: %q", hint)
	}
	if strings.Contains(hint, "required") {
		t.Fatalf("issue text drawn on key hint row: %q", hint)
	}
	if !strings.Contains(got, "management address is required") {
		t.Fatal("management address issue not shown")
	}
}

func TestStorageConfirmErrorWrapsInsideFrame(t *testing.T) {
	hw := Hardware{CPUCores: 4, RAMGiB: 36, DiskGiB: 86, NICs: []string{"enp0s2"}}
	cat, err := ui.LoadCatalog(ui.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	theme := ui.NewThemeForModeGlyphs(ui.ColorNone, false)
	msg := "--step remove-bootstrap: exit status 1: first-boot-enrol: clevis TPM token does not unlock header; keeping bootstrap key: exit status 1"
	for _, sub := range []int{2, 3, 4} {
		got := Render(theme, cat, hw, FreshDraft(hw, ui.LangEN), ViewState{Step: StepStorage, StorageSub: sub, StorageError: msg})
		if !strings.Contains(got, "keeping bootstrap key") {
			t.Fatalf("sub %d: end of error not shown", sub)
		}
		for i, l := range strings.Split(got, "\n") {
			if w := runewidth.StringWidth(l); w != ui.MinCols {
				t.Fatalf("sub %d row %d: width %d, want %d: %q", sub, i, w, ui.MinCols, l)
			}
		}
		assertSetupFooterIntact(t, got)
	}
}

// r1-rc7: Review clipped the Apply error to one row, hiding the cause.
func TestReviewApplyErrorWrapsInsideFrame(t *testing.T) {
	hw := Hardware{CPUCores: 4, RAMGiB: 36, DiskGiB: 86, NICs: []string{"enp0s2"}}
	cat, err := ui.LoadCatalog(ui.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	theme := ui.NewThemeForModeGlyphs(ui.ColorNone, false)
	msg := "step secrets: compose validate: compose config: exit status 1: error while interpolating networks.goblin-sessions.ipam.config.[].ip_range: required variable GOBLIN_SESSION_IP_RANGE is missing"
	got := Render(theme, cat, hw, FreshDraft(hw, ui.LangEN), ViewState{Step: StepReview, ApplyError: msg})
	if !strings.Contains(got, "is missing") {
		t.Fatal("end of apply error not shown")
	}
	for i, l := range strings.Split(got, "\n") {
		if w := runewidth.StringWidth(l); w != ui.MinCols {
			t.Fatalf("row %d: width %d, want %d: %q", i, w, ui.MinCols, l)
		}
	}
	assertSetupFooterIntact(t, got)
}
