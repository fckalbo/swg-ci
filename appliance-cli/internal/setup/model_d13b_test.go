package setup

import (
	"errors"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

type failPrivDisk struct{}

func (failPrivDisk) RunDiskEnrolStep(string) error {
	return errors.New("fork/exec /usr/local/sbin/amastan-priv: no such file or directory")
}

func TestPackFitFailBlocksEnterViaUpdate(t *testing.T) {
	hw := Hardware{
		CPUCores:  8,
		RAMGiB:    16,
		DiskGiB:   51,
		DiskKnown: true,
		NICCount:  2,
		NICs:      []string{"ens3", "ens4"},
	}
	cat, err := ui.LoadCatalog(ui.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	m := newModel(Options{Lang: ui.LangEN}, cat, hw)
	m.view.Step = StepPack
	m.view.PackIndex = 0 // Community Lite — needs 80 GiB disk
	if AssessFit(hw, Packs()[0]) != FitFail {
		t.Fatal("precondition: lite should not fit")
	}
	beforePack := m.draft.Pack
	m = press(m, tea.KeyMsg{Type: tea.KeyEnter})
	if m.draft.Pack != beforePack {
		t.Fatalf("FitFail enter must not change pack draft (was %q now %q)", beforePack, m.draft.Pack)
	}
	if m.view.Step != StepPack {
		t.Fatalf("FitFail pack must not advance; step=%d", m.view.Step)
	}
	screen := m.View()
	if !strings.Contains(screen, "needs more CPU, RAM, or disk") {
		t.Fatalf("fail message missing from view:\n%s", screen)
	}
}

func TestStorageEnrolErrorShowsOnMainView(t *testing.T) {
	hw := GoldenHardware()
	cat, err := ui.LoadCatalog(ui.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	m := newModel(Options{Lang: ui.LangEN}, cat, hw)
	m.diskRunner = failPrivDisk{}
	m.view.Step = StepStorage
	m.view.StorageSub = 0

	out, cmd := m.Update(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	if cmd == nil {
		t.Fatal("expected disk enrol cmd")
	}
	msg := cmd()
	out, _ = out.(*model).Update(msg)
	m = out.(*model)
	if m.view.StorageError == "" {
		t.Fatal("expected storage error")
	}
	screen := m.View()
	if !strings.Contains(screen, "amastan-priv") {
		t.Fatalf("error not in view:\n%s", screen)
	}
}
