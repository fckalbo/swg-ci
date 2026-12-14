package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/edition"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

// Tests in this package never see the build host's /etc/amastan/edition.
func TestMain(m *testing.M) {
	readEdition = func() (edition.Edition, bool) { return "", false }
	os.Exit(m.Run())
}

// withEditionFile points Setup at an edition file the way the release image has it.
func withEditionFile(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	_ = os.WriteFile(marker, []byte("1\n"), 0o644)
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	p := filepath.Join(dir, "etc-amastan-edition")
	if body != "" {
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("AMASTAN_EDITION_FILE", p)
	t.Setenv("AMASTAN_SETUP_DRAFT", filepath.Join(dir, "draft.json"))
	old := readEdition
	readEdition = edition.Read
	t.Cleanup(func() { readEdition = old })
}

func plain(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b {
			for i < len(s) && !((s[i] >= 'a' && s[i] <= 'z') || (s[i] >= 'A' && s[i] <= 'Z')) {
				i++
			}
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// Coordinator item 7: /etc/amastan/edition presets the pack and removes the Pack screen.
func TestEditionPresetSkipsPackScreen(t *testing.T) {
	for _, tc := range []struct {
		body string
		want PackID
	}{{"lite\n", PackCommunityLite}, {"community\n", PackCommunityStandard}} {
		t.Run(strings.TrimSpace(tc.body), func(t *testing.T) {
			withEditionFile(t, tc.body)
			cat := ui.DefaultCatalog()
			m := newModel(Options{Lang: ui.LangEN, ColorMode: ui.ColorNone}, cat, GoldenHardware())
			if m.draft.Pack != tc.want || m.draft.Edition == "" {
				t.Fatalf("pack %q edition %q, want %q", m.draft.Pack, m.draft.Edition, tc.want)
			}
			m.handleKey(tea.KeyMsg{Type: tea.KeyEnter}) // Welcome → Language
			m.handleKey(tea.KeyMsg{Type: tea.KeyEnter}) // Language → (no Pack) Agreement
			if m.view.Step != StepAgreement {
				t.Fatalf("after Language: step %d, want Agreement %d", m.view.Step, StepAgreement)
			}
			view := plain(m.View())
			for _, mark := range []string{"+", "o", "*"} {
				if strings.Contains(view, "│ "+mark+" "+cat.T("step.pack")+" ") {
					t.Fatalf("Pack still in the step list:\n%s", view)
				}
			}
			if !strings.Contains(view, "Step 3 of 15") {
				t.Fatalf("footer should count 15 steps without Pack:\n%s", view)
			}
			for _, paid := range []string{"Business", "Company"} {
				if strings.Contains(view, paid) {
					t.Fatalf("paid pack %q shown on an edition image", paid)
				}
			}
			m.handleKey(tea.KeyMsg{Type: tea.KeyEsc})
			if m.view.Step != StepLanguage {
				t.Fatalf("Esc from Agreement: step %d, want Language", m.view.Step)
			}
		})
	}
}

func TestNoEditionFileKeepsPackScreen(t *testing.T) {
	withEditionFile(t, "")
	m := newModel(Options{Lang: ui.LangEN, ColorMode: ui.ColorNone}, ui.DefaultCatalog(), GoldenHardware())
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	if m.view.Step != StepPack || m.draft.Edition != "" {
		t.Fatalf("step %d edition %q", m.view.Step, m.draft.Edition)
	}
	if !strings.Contains(plain(m.View()), "Step 3 of 16") {
		t.Fatal("dev image keeps 16 steps")
	}
}

func TestInvalidEditionFileIsIgnored(t *testing.T) {
	withEditionFile(t, "business\n")
	m := newModel(Options{Lang: ui.LangEN}, ui.DefaultCatalog(), GoldenHardware())
	if m.draft.Edition != "" {
		t.Fatalf("invalid edition accepted: %q", m.draft.Edition)
	}
}

// A box below the preset edition's minimum gets the Pack screen's refusal on
// Welcome, and Review cannot apply.
func TestEditionPresetBelowMinimumRefused(t *testing.T) {
	withEditionFile(t, "community\n")
	small := Hardware{CPUCores: 4, RAMGiB: 12, DiskGiB: 100, DiskKnown: true, NICCount: 1, NICs: []string{"ens3"}}
	cat := ui.DefaultCatalog()
	m := newModel(Options{Lang: ui.LangEN, ColorMode: ui.ColorNone}, cat, small)
	welcome := plain(m.View())
	if !strings.Contains(welcome, cat.T("pack.fail.community-standard")) {
		t.Fatalf("Welcome lacks the refusal:\n%s", welcome)
	}
	found := false
	for _, iss := range CollectApplyIssues(m.draft) {
		if strings.Contains(iss.Message, "below the minimum") {
			found = true
		}
	}
	if !found {
		t.Fatal("Review must refuse apply on a box below the edition minimum")
	}
}
