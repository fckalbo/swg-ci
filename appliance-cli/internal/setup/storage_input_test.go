package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func storageModelTPMAbsent() *model {
	m := newModel(Options{Lang: "en"}, nil, GoldenHardware())
	m.view.Step = StepStorage
	m.view.RecoveryCode = "2345-ABCD-WXYZ-EFGH-JKMN-PQeS"
	return m
}

func keyRunes(s string) []tea.KeyMsg {
	var out []tea.KeyMsg
	for _, r := range s {
		out = append(out, tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{r}})
	}
	return out
}

func installDisposableMarker(t *testing.T) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "disposable-vm-test")
	if err := os.WriteFile(p, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(p)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
}

func typeViaUpdate(t *testing.T, m *model, s string) *model {
	t.Helper()
	for _, km := range keyRunes(s) {
		updated, _ := m.Update(km)
		m = updated.(*model)
	}
	return m
}

func TestStorageManualPassphraseTabEnterExactBytes(t *testing.T) {
	m := storageModelTPMAbsent()
	m.view.StorageSub = 3
	m.view.ManualPassFocus = 0
	want := "secret-pass-e1"
	for _, km := range keyRunes(want) {
		updated, _ := m.handleStorageTextInput(km)
		m = updated.(*model)
	}
	updated, _ := m.handleStorageTextInput(tea.KeyMsg{Type: tea.KeyTab})
	m = updated.(*model)
	for _, km := range keyRunes(want) {
		updated, _ = m.handleStorageTextInput(km)
		m = updated.(*model)
	}
	if m.view.ManualPass != want || m.view.ManualPass2 != want {
		t.Fatalf("got %q / %q want %q", m.view.ManualPass, m.view.ManualPass2, want)
	}
}

func TestStorageRecoveryConfirmWithE(t *testing.T) {
	m := storageModelTPMAbsent()
	m.view.StorageSub = 2
	want := "PQeS"
	for _, km := range keyRunes(want) {
		updated, _ := m.handleStorageTextInput(km)
		m = updated.(*model)
	}
	if m.view.RecoveryConfirm != want {
		t.Fatalf("confirm=%q want %q", m.view.RecoveryConfirm, want)
	}
}

func TestStorageAlphabetInTextFields(t *testing.T) {
	subs := []struct {
		name   string
		sub    int
		max    int
		alphas []string
		set    func(*model)
		get    func(*model) string
	}{
		{
			name: "confirm", sub: 2, max: 8,
			alphas: []string{"ABCDEFGH", "ijklmnop", "12345678"},
			set:    func(m *model) { m.view.StorageSub = 2; m.view.RecoveryConfirm = "" },
			get:    func(m *model) string { return m.view.RecoveryConfirm },
		},
		{
			name: "retype", sub: 4, max: 80,
			alphas: []string{
				"abcdefghijklmnopqrstuvwxyz",
				"ABCDEFGHIJKLMNOPQRSTUVWXYZ",
				"0123456789",
			},
			set: func(m *model) { m.view.StorageSub = 4; m.view.RecoveryRetype = "" },
			get: func(m *model) string { return m.view.RecoveryRetype },
		},
		{
			name: "pass1", sub: 3, max: 64,
			alphas: func() []string {
				var chunks []string
				var b strings.Builder
				for r := rune(33); r <= 126; r++ {
					if unicode.IsSpace(r) {
						continue
					}
					b.WriteRune(r)
					if b.Len() >= 64 {
						chunks = append(chunks, b.String())
						b.Reset()
					}
				}
				if b.Len() > 0 {
					chunks = append(chunks, b.String())
				}
				return chunks
			}(),
			set: func(m *model) {
				m.view.StorageSub = 3
				m.view.ManualPassFocus = 0
				m.view.ManualPass = ""
			},
			get: func(m *model) string { return m.view.ManualPass },
		},
	}
	for _, tc := range subs {
		t.Run(tc.name, func(t *testing.T) {
			var full strings.Builder
			for _, chunk := range tc.alphas {
				m := storageModelTPMAbsent()
				tc.set(m)
				m = typeViaUpdate(t, m, chunk)
				got := tc.get(m)
				if got != chunk {
					t.Fatalf("chunk %q got %q", chunk, got)
				}
				full.WriteString(chunk)
			}
			want := full.String()
			if len(want) > tc.max {
				want = want[:tc.max]
			}
			m := storageModelTPMAbsent()
			tc.set(m)
			m = typeViaUpdate(t, m, want)
			if got := tc.get(m); got != want {
				t.Fatalf("full field=%q want %q (max %d)", got, want, tc.max)
			}
		})
	}
}

func TestStorageEKeyViaHandleKeyInRecoverySub(t *testing.T) {
	m := storageModelTPMAbsent()
	m.view.StorageSub = 2
	m.view.RecoveryConfirm = "PQ"
	updated, _ := m.handleKey(tea.KeyMsg{Type: tea.KeyRunes, Runes: []rune{'e'}})
	m2 := updated.(*model)
	if m2.view.RecoveryConfirm != "PQe" {
		t.Fatalf("handleKey: %q", m2.view.RecoveryConfirm)
	}
}

func TestTwelveCharPassphraseMin(t *testing.T) {
	pass := "exactly12chr"
	if err := validateOperatorSecret(pass, "disk passphrase", 12); err != nil {
		t.Fatal(err)
	}
	if err := validateOperatorSecret("only11chars", "disk passphrase", 12); err == nil {
		t.Fatal("expected too short")
	}
}

func TestStoragePassphraseViaUpdatePath(t *testing.T) {
	installDisposableMarker(t)
	t.Setenv("AMASTAN_PRIV_DRY", "1")
	m := storageModelTPMAbsent()
	m.view.StorageSub = 3
	m.view.ManualPassFocus = 0
	m.draft.Storage.DataDisk = "/dev/sdb"
	want := "secret-pass-e1"
	for _, km := range keyRunes(want) {
		updated, _ := m.Update(km)
		m = updated.(*model)
	}
	updated, _ := m.Update(tea.KeyMsg{Type: tea.KeyTab})
	m = updated.(*model)
	for _, km := range keyRunes(want) {
		updated, _ = m.Update(km)
		m = updated.(*model)
	}
	if m.view.ManualPass != want || m.view.ManualPass2 != want {
		t.Fatalf("Update path bytes: %q / %q", m.view.ManualPass, m.view.ManualPass2)
	}
}
