package sessionlock

import (
	"testing"
	"time"
)

func TestGuardPasswordLockoutAndRecovery(t *testing.T) {
	clock := &FakeClock{Current: time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)}
	hash, err := HashRecoveryCode("ABCDEFGHIJKLMNOPQRSTUVWXYZ1234")
	if err != nil {
		t.Fatal(err)
	}
	g := NewGuard(clock, FakeAuthenticator{Password: "good-pass"}, StaticRecoveryVerifier{Hash: hash})

	if g.IsUnlocked(clock.Now()) {
		t.Fatal("expected locked at start")
	}

	for i := 0; i < MaxPasswordAttempts-1; i++ {
		if got := g.TryPassword(clock.Now(), "bad"); got != TryWrong {
			t.Fatalf("attempt %d: got %v want TryWrong", i+1, got)
		}
	}
	if got := g.TryPassword(clock.Now(), "bad"); got != TryLockout {
		t.Fatalf("attempt %d: got %v want TryLockout", MaxPasswordAttempts, got)
	}
	snap := g.Snapshot(clock.Now())
	if snap.LockoutRemaining < LockoutDuration-time.Second {
		t.Fatalf("lockout remaining %s", snap.LockoutRemaining)
	}

	clock.Advance(LockoutDuration + time.Second)
	if got := g.TryPassword(clock.Now(), "good-pass"); got != TryOK {
		t.Fatalf("good password: %v", got)
	}
	if !g.IsUnlocked(clock.Now()) {
		t.Fatal("expected unlocked")
	}

	g.ManualLock()
	if g.IsUnlocked(clock.Now()) {
		t.Fatal("expected locked after manual lock")
	}

	if got := g.TryRecovery(clock.Now(), "ABCDEFGHIJKLMNOPQRSTUVWXYZ1234"); got != TryOK {
		t.Fatalf("recovery unlock: %v", got)
	}
}

func TestGuardIdleAutoLock(t *testing.T) {
	clock := &FakeClock{Current: time.Date(2026, 11, 10, 10, 0, 0, 0, time.UTC)}
	g := NewGuard(clock, FakeAuthenticator{Password: "p"}, StaticRecoveryVerifier{})
	if g.TryPassword(clock.Now(), "p") != TryOK {
		t.Fatal("unlock")
	}
	clock.Advance(IdleLockAfter + time.Second)
	g.ApplyIdleLock(clock.Now())
	if g.IsUnlocked(clock.Now()) {
		t.Fatal("expected idle lock")
	}
}

func TestGuardUnavailableAuthenticator(t *testing.T) {
	clock := &FakeClock{}
	g := NewGuard(clock, FakeAuthenticator{Err: ErrAuthenticatorUnavailable}, StaticRecoveryVerifier{})
	if got := g.TryPassword(clock.Now(), "x"); got != TryUnavailable {
		t.Fatalf("got %v", got)
	}
}

func TestVerifyArgon2idRejectsWrongCode(t *testing.T) {
	hash, err := HashRecoveryCode("RIGHT-CODE-30CHARS-EXAMPLE-12")
	if err != nil {
		t.Fatal(err)
	}
	ok, err := verifyArgon2id(hash, "WRONG-CODE-30CHARS-EXAMPLE-12")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("expected mismatch")
	}
}
