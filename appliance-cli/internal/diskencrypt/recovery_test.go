package diskencrypt

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
)

func TestRecoveryAlphabetAndEntropy(t *testing.T) {
	if RecoveryEntropyBits() < 120 {
		t.Fatalf("entropy %.1f < 120", RecoveryEntropyBits())
	}
	code, err := GenerateRecoveryCode()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateRecoveryShape(code); err != nil {
		t.Fatal(err)
	}
	for _, r := range "0O1Il" {
		if containsRune(code, r) {
			t.Fatalf("ambiguous rune %q in %q", r, code)
		}
	}
	hash, err := sessionlock.HashRecoveryCode(code)
	if err != nil {
		t.Fatal(err)
	}
	ok, err := sessionlock.StaticRecoveryVerifier{Hash: hash}.VerifyRecovery(code)
	if err != nil || !ok {
		t.Fatalf("verify: ok=%v err=%v", ok, err)
	}
}

func containsRune(s string, r rune) bool {
	for _, c := range s {
		if c == r {
			return true
		}
	}
	return false
}

func TestStateMachineResume(t *testing.T) {
	dir := t.TempDir()
	st, err := LoadState(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.NextStep() != StepUnlockBootstrap {
		t.Fatalf("next=%q", st.NextStep())
	}
	if err := CompleteStep(dir, &st, StepUnlockBootstrap, "ok"); err != nil {
		t.Fatal(err)
	}
	st, _ = LoadState(dir)
	if st.NextStep() != StepReencrypt {
		t.Fatalf("next=%q", st.NextStep())
	}
	st.Reencrypt.Started = true
	st.Reencrypt.Completed = false
	if pub := FromState(st); !pub.ReencryptActive {
		t.Fatal("expected active reencrypt")
	}
}
