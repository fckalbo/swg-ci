package console

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	tea "github.com/charmbracelet/bubbletea"
)

// B6.6: the production guard unlocks with the console password Setup stored
// (no PAM helper on the image: /usr/libexec/amastan/amastan-pamverify is not built).
func TestDefaultGuardUnlocksWithSetupConsolePassword(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	_ = os.WriteFile(marker, []byte("1\n"), 0o644)
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	hashPath := filepath.Join(dir, "console-password.argon2")
	t.Setenv("AMASTAN_CONSOLE_PASSWORD_HASH", hashPath)
	t.Setenv("AMASTAN_PAM_HELPER", filepath.Join(dir, "no-pam-helper"))
	t.Setenv("AMASTAN_RECOVERY_HASH", filepath.Join(dir, "recovery.codehash"))
	hash, err := sessionlock.HashPassword("BatteryStaple2Horse")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hashPath, []byte(hash+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	root := t.TempDir()
	writeRuntimeEnv(t, root)
	deps := fixtureConsoleDeps(t, root)
	deps.SessionGuard = defaultSessionGuard
	opts := Options{ColorMode: ui.ColorNone, Refresh: time.Hour, Root: root, StateDir: filepath.Join(root, "st")}
	m := newModel(opts, ui.DefaultCatalog(), CollectContext(root, opts.StateDir, deps, nil), deps)

	type key = tea.KeyMsg
	upd, _ := m.handleKey(key{Type: tea.KeyRunes, Runes: []rune{'u'}})
	m = upd.(model)
	for _, r := range "wrong-password" {
		upd, _ = m.handleKey(key{Type: tea.KeyRunes, Runes: []rune{r}})
		m = upd.(model)
	}
	upd, _ = m.handleKey(key{Type: tea.KeyEnter})
	m = upd.(model)
	if m.guard.IsUnlocked(time.Now()) || m.view.UnlockMsg != ui.DefaultCatalog().T("console.unlock.wrong") {
		t.Fatalf("wrong password: unlocked=%v msg=%q", m.guard.IsUnlocked(time.Now()), m.view.UnlockMsg)
	}
	for _, r := range "BatteryStaple2Horse" {
		upd, _ = m.handleKey(key{Type: tea.KeyRunes, Runes: []rune{r}})
		m = upd.(model)
	}
	upd, _ = m.handleKey(key{Type: tea.KeyEnter})
	m = upd.(model)
	if !m.guard.IsUnlocked(time.Now()) || m.view.Page != PageHome {
		t.Fatalf("console password did not unlock: msg=%q page=%v", m.view.UnlockMsg, m.view.Page)
	}
}

// The recovery code hash is written by disk enrolment at /etc/amastan/recovery.codehash;
// the console used to read /var/lib/amastan/recovery.argon2, which nothing writes.
func TestRecoveryUnlockReadsEnrolmentHashPath(t *testing.T) {
	if got := defaultRecoveryPath(); got != "/etc/amastan/recovery.codehash" {
		t.Fatalf("recovery hash path %q", got)
	}
	root := t.TempDir()
	if err := diskencrypt.CommitRecoveryHashFromCode(root, "ABCD-EFGH-IJKL-MNOP"); err != nil {
		t.Fatal(err)
	}
	v := sessionlock.FileRecoveryVerifier{Path: filepath.Join(root, defaultRecoveryPath())}
	if ok, err := v.VerifyRecovery("ABCD-EFGH-IJKL-MNOP"); !ok || err != nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
}

// Console shortcuts (q, l, u, r, k, j, space) must be typeable inside a password.
func TestUnlockPromptTakesShortcutLetters(t *testing.T) {
	clock := &sessionlock.FakeClock{Current: time.Date(2026, 11, 10, 12, 0, 0, 0, time.UTC)}
	guard := sessionlock.NewGuard(clock, sessionlock.FakeAuthenticator{Password: "quirk lj 12"}, sessionlock.StaticRecoveryVerifier{})
	root := t.TempDir()
	writeRuntimeEnv(t, root)
	deps := fixtureConsoleDeps(t, root)
	deps.SessionGuard = func() *sessionlock.Guard { return guard }
	opts := Options{ColorMode: ui.ColorNone, Refresh: time.Hour, Root: root}
	m := newModel(opts, ui.DefaultCatalog(), CollectContext(root, "", deps, nil), deps)
	m.clock = clock
	upd, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'u'}})
	m = upd.(model)
	for _, r := range "quirk lj 12" {
		k := tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}}
		if r == ' ' {
			k = tea.KeyMsg{Type: tea.KeySpace, Runes: []rune{' '}}
		}
		var cmd tea.Cmd
		upd, cmd = m.handleKey(k)
		m = upd.(model)
		if cmd != nil {
			t.Fatalf("key %q triggered a command (quit?)", r)
		}
	}
	upd, _ = m.handleKey(tea.KeyMsg{Type: tea.KeyEnter})
	m = upd.(model)
	if !guard.IsUnlocked(clock.Now()) {
		t.Fatalf("not unlocked: %q", m.view.UnlockMsg)
	}
}
