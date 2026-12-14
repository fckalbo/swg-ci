package sessionlock

import (
	"sync"
	"time"
)

// Policy constants from doc 24 console lock behaviour.
const (
	ConsoleUser         = "amastan"
	MaxPasswordAttempts = 3
	LockoutDuration     = 5 * time.Minute
	IdleLockAfter       = 5 * time.Minute
)

// TryResult classifies an unlock attempt outcome.
type TryResult int

const (
	TryOK TryResult = iota
	TryWrong
	TryLockout
	TryUnavailable
	TryError
)

// DisplaySnapshot drives console footer copy (no secrets).
type DisplaySnapshot struct {
	Locked           bool
	LockoutRemaining time.Duration
	LastFailure      bool
}

// Guard tracks locked vs unlocked console actions with rate limits and idle timeout.
// Viewing status remains allowed while Locked is true.
type Guard struct {
	clock    Clock
	auth     PasswordAuthenticator
	recovery RecoveryVerifier

	mu sync.Mutex

	unlocked       bool
	failedAttempts int
	lockoutUntil   time.Time
	lastActivity   time.Time
}

// NewGuard builds a guard that starts locked.
func NewGuard(clock Clock, auth PasswordAuthenticator, recovery RecoveryVerifier) *Guard {
	now := clock.Now()
	return &Guard{
		clock:        clock,
		auth:         auth,
		recovery:     recovery,
		unlocked:     false,
		lastActivity: now,
	}
}

// IsUnlocked reports whether privileged console actions may run (after idle + lockout checks).
func (g *Guard) IsUnlocked(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.applyIdleLockLocked(now)
	return g.unlocked && !g.inLockoutLocked(now)
}

// ManualLock forces the locked state (viewing still allowed).
func (g *Guard) ManualLock() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.unlocked = false
}

// Touch records operator activity to defer idle auto-lock.
func (g *Guard) Touch(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.lastActivity = now
}

// ApplyIdleLock locks the session after idle timeout when currently unlocked.
func (g *Guard) ApplyIdleLock(now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.applyIdleLockLocked(now)
}

func (g *Guard) applyIdleLockLocked(now time.Time) {
	if g.unlocked && now.Sub(g.lastActivity) >= IdleLockAfter {
		g.unlocked = false
	}
}

func (g *Guard) inLockoutLocked(now time.Time) bool {
	return !g.lockoutUntil.IsZero() && now.Before(g.lockoutUntil)
}

// TryPassword attempts PAM authentication for ConsoleUser.
func (g *Guard) TryPassword(now time.Time, password string) TryResult {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inLockoutLocked(now) {
		return TryLockout
	}
	if g.auth == nil {
		return TryUnavailable
	}
	ok, err := g.auth.VerifyPassword(ConsoleUser, password)
	if err != nil {
		if err == ErrAuthenticatorUnavailable {
			return TryUnavailable
		}
		return TryError
	}
	if !ok {
		g.failedAttempts++
		if g.failedAttempts >= MaxPasswordAttempts {
			g.lockoutUntil = now.Add(LockoutDuration)
			g.failedAttempts = 0
			return TryLockout
		}
		return TryWrong
	}
	g.unlocked = true
	g.failedAttempts = 0
	g.lockoutUntil = time.Time{}
	g.lastActivity = now
	return TryOK
}

// TryRecovery verifies the recovery code and unlocks on success (same lockout counter).
func (g *Guard) TryRecovery(now time.Time, code string) TryResult {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inLockoutLocked(now) {
		return TryLockout
	}
	if g.recovery == nil {
		return TryUnavailable
	}
	ok, err := g.recovery.VerifyRecovery(code)
	if err != nil {
		if err == ErrRecoveryUnavailable {
			return TryUnavailable
		}
		return TryError
	}
	if !ok {
		g.failedAttempts++
		if g.failedAttempts >= MaxPasswordAttempts {
			g.lockoutUntil = now.Add(LockoutDuration)
			g.failedAttempts = 0
			return TryLockout
		}
		return TryWrong
	}
	g.unlocked = true
	g.failedAttempts = 0
	g.lockoutUntil = time.Time{}
	g.lastActivity = now
	return TryOK
}

// Snapshot returns UI metadata for the current guard state.
func (g *Guard) Snapshot(now time.Time) DisplaySnapshot {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.applyIdleLockLocked(now)
	snap := DisplaySnapshot{Locked: !g.unlocked || g.inLockoutLocked(now)}
	if g.inLockoutLocked(now) {
		snap.LockoutRemaining = g.lockoutUntil.Sub(now)
		if snap.LockoutRemaining < 0 {
			snap.LockoutRemaining = 0
		}
	}
	return snap
}
