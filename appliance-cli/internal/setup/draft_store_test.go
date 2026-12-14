package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

func draftTestEnv(t *testing.T) (draftFile, stateRoot string) {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	_ = os.WriteFile(marker, []byte("1\n"), 0o644)
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	draftFile = filepath.Join(dir, "var/lib/amastan/setup-draft.json")
	stateRoot = filepath.Join(dir, "disk-root")
	t.Setenv("AMASTAN_SETUP_DRAFT", draftFile)
	t.Setenv("AMASTAN_DISK_ENCRYPT_ROOT", stateRoot)
	return draftFile, stateRoot
}

// B7.3: answers survive a restart of Setup; secrets do not.
func TestSetupAnswersSurviveRestart(t *testing.T) {
	draftFile, _ := draftTestEnv(t)
	cat := ui.DefaultCatalog()
	hw := GoldenHardware()

	m := newModel(Options{Lang: ui.LangEN}, cat, hw)
	// A step change saves the answers.
	m.Update(tea.KeyMsg{Type: tea.KeyEnter}) // Welcome → Language
	if _, err := os.Stat(draftFile); err != nil {
		t.Fatalf("no draft saved after a step change: %v", err)
	}
	golden := GoldenDraft(hw)
	golden.Hardware = hw
	golden.LicenceKey = "LIC-SECRET-1234"
	golden.Network.ProxyURL = "http://proxyuser:proxy-secret@proxy.example.test:3128"
	m.draft = golden
	m.view.Step = StepTraffic
	m.saveDraft()

	fi, err := os.Stat(draftFile)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("draft mode %v, want 0600", fi.Mode().Perm())
	}
	body, _ := os.ReadFile(draftFile)
	for _, secret := range []string{golden.Accounts.AdminPassword, golden.Accounts.ConsolePassword, "LIC-SECRET-1234", "proxy-secret"} {
		if secret != "" && strings.Contains(string(body), secret) {
			t.Fatalf("draft file contains a secret %q:\n%s", secret, body)
		}
	}

	// "Reboot": a new Setup process.
	r := newModel(Options{Lang: ui.LangEN}, cat, hw)
	if r.draft.Network.MgmtAddr != golden.Network.MgmtAddr || r.draft.Identity.Hostname != golden.Identity.Hostname ||
		r.draft.Accounts.AdminUser != golden.Accounts.AdminUser || r.draft.Identity.AdminFQDN != golden.Identity.AdminFQDN ||
		r.draft.Pack != golden.Pack || r.draft.Traffic.FailMode != golden.Traffic.FailMode {
		t.Fatalf("answers not restored: %+v", r.draft)
	}
	if r.draft.Network.ProxyURL != "http://proxyuser@proxy.example.test:3128" {
		t.Fatalf("proxy URL %q", r.draft.Network.ProxyURL)
	}
	if r.draft.Accounts.AdminPassword != "" || r.draft.Accounts.ConsolePassword != "" || r.draft.LicenceKey != "" {
		t.Fatal("secrets must be asked again")
	}
	if r.view.Step != StepAccounts {
		t.Fatalf("resume at step %d, want Accounts (%d) to re-enter passwords", r.view.Step, StepAccounts)
	}
}

func TestSetupDraftRemovedAfterApply(t *testing.T) {
	draftFile, _ := draftTestEnv(t)
	m := newModel(Options{Lang: ui.LangEN}, ui.DefaultCatalog(), GoldenHardware())
	m.view.Step = StepNetwork
	m.saveDraft()
	m.handleApplyMsg(applyMsg{result: ApplyResult{StackActive: true, StackDetail: "ok"}})
	if _, err := os.Stat(draftFile); !os.IsNotExist(err) {
		t.Fatal("draft must be removed once Setup applied")
	}
}

// B7.3: a finished disk enrolment is not repeated and the recovery code is not asked again.
func TestFinishedDiskEnrolmentIsNotAskedAgain(t *testing.T) {
	_, stateRoot := draftTestEnv(t)
	st := diskencrypt.State{SetupDone: true, Steps: map[string]diskencrypt.StepRecord{
		diskencrypt.StepAddRecovery: {CompletedAt: time.Now().UTC()},
		diskencrypt.StepFinalize:    {CompletedAt: time.Now().UTC()},
	}}
	if err := diskencrypt.SaveState(stateRoot, st); err != nil {
		t.Fatal(err)
	}
	m := newModel(Options{Lang: ui.LangEN}, ui.DefaultCatalog(), GoldenHardware())
	if !m.draft.Storage.DiskEncAck || !m.view.DiskEncDone {
		t.Fatal("finished enrolment must count as acknowledged after a restart")
	}
	m.view.Step = StepStorage
	if cmd := m.startDiskEnrol(); cmd != nil {
		t.Fatal("enrolment must not run again")
	}
	if m.view.StorageSub != 0 || m.view.RecoveryCode != "" {
		t.Fatalf("recovery code asked again: sub=%d", m.view.StorageSub)
	}
	for _, iss := range ValidateStep(StepStorage, m.draft) {
		if iss.Field == "disk_enc" {
			t.Fatalf("storage still blocks on disk encryption: %s", iss.Message)
		}
	}
}

func TestDraftNotKeptWhenNotRootWithoutOverride(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root")
	}
	if p := draftPath(); p != "" {
		t.Fatalf("draftPath=%q for a non-root run without override", p)
	}
}
