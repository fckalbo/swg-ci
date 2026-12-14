package breakglass

import (
	"errors"
	"time"
)

// ExpireCheck closes breakglass when not_after has passed or state is invalid.
func ExpireCheck(now time.Time) error {
	_ = AuditSSHLoginsFromJournal()
	st, err := LoadActiveState()
	if err != nil {
		return err
	}
	if !activeBundleIsCurrent(st) {
		return ensureClosed("idle")
	}
	na, err := time.Parse(time.RFC3339, st.Bundle.NotAfter)
	if err != nil {
		return closeActive("invalid-not-after", st)
	}
	if now.After(na) {
		return closeActive("expired", st)
	}
	// also refuse to keep ssh open before not_before (clock adjustment)
	nb, err := time.Parse(time.RFC3339, st.Bundle.NotBefore)
	if err == nil && now.Before(nb.Add(-clockSkew)) {
		return closeActive("not-yet-valid", st)
	}
	return nil
}

// BootCheck runs at boot (amastan-breakglass-boot.service): it closes a window
// that ended while the box was off, and restarts SSH for one that is still open
// (install starts ssh.socket but does not enable it, so a reboot stops it).
func BootCheck(now time.Time) error {
	if err := ExpireCheck(now); err != nil {
		return err
	}
	st, err := LoadActiveState()
	if err != nil || st == nil || !WindowActive(st, now) {
		return err
	}
	ip := ManagementIP()
	if ip == "" {
		return closeActive("management-address-not-set", st)
	}
	if err := writeListenConfig(ip); err != nil {
		return err
	}
	// --no-block: this unit runs early in boot; do not wait on the socket job.
	if err := runSystemctl("start", "--no-block", "ssh.socket"); err != nil {
		return err
	}
	_ = AuditAppend("reopened-after-boot")
	return nil
}

// Revoke closes an active bundle immediately (customer action).
func Revoke() error {
	_ = AuditSSHLoginsFromJournal()
	st, err := LoadActiveState()
	if err != nil {
		return err
	}
	if !activeBundleIsCurrent(st) {
		return ErrNoActiveBundle
	}
	st.Revoked = true
	_ = SaveActiveState(st)
	return closeActive("revoke", st)
}

func ensureClosed(reason string) error {
	st, _ := LoadActiveState()
	if st != nil && activeBundleIsCurrent(st) {
		return closeActive(reason, st)
	}
	// No active bundle: still ensure ssh masked and keys gone.
	_ = ClearExpireTimer()
	if err := CloseSSH(); err != nil {
		return err
	}
	return nil
}

func closeActive(reason string, st *ActiveState) error {
	_ = ClearExpireTimer()
	if err := CloseSSH(); err != nil {
		return err
	}
	if st != nil {
		st.Revoked = true
		_ = SaveActiveState(st)
	}
	_ = ClearActiveState()
	_ = AuditAppend("closed:" + reason)
	return nil
}

// ShouldBeClosed reports whether an active state is past not_after.
func ShouldBeClosed(st *ActiveState, now time.Time) bool {
	if st == nil || !activeBundleIsCurrent(st) {
		return true
	}
	na, err := time.Parse(time.RFC3339, st.Bundle.NotAfter)
	if err != nil {
		return true
	}
	return now.After(na)
}

// WindowActive reports whether now is inside the bundle window.
func WindowActive(st *ActiveState, now time.Time) bool {
	if st == nil || !activeBundleIsCurrent(st) {
		return false
	}
	nb, err1 := time.Parse(time.RFC3339, st.Bundle.NotBefore)
	na, err2 := time.Parse(time.RFC3339, st.Bundle.NotAfter)
	if err1 != nil || err2 != nil {
		return false
	}
	return !now.Before(nb.Add(-clockSkew)) && !now.After(na)
}

// ErrExpired is returned by helpers when window ended.
var ErrExpired = errors.New("breakglass window expired")
