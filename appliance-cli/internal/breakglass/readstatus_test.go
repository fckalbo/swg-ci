package breakglass

import (
	"os"
	"testing"
	"time"
)

// ReadStatus runs on every Admin UI page view (host agent): it must not touch
// ssh units or systemd, even when nothing is open.
func TestReadStatusHasNoSideEffects(t *testing.T) {
	testHostEnv(t)
	now := time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	rep, err := ReadStatus(now)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Active || rep.Summary != "inactive" {
		t.Fatalf("idle: %+v", rep)
	}
	if _, err := os.Stat(os.Getenv("AMASTAN_BREAKGLASS_SSH_CTL")); !os.IsNotExist(err) {
		t.Fatalf("ReadStatus ran ssh/systemctl commands (control log exists, err=%v)", err)
	}

	st := &ActiveState{Bundle: Bundle{
		Version: 1, ApplianceID: "dep-testbox", CaseID: "SUP-9",
		NotBefore: "2026-11-24T10:00:00Z", NotAfter: "2026-11-24T14:00:00Z", Nonce: "n1",
	}}
	if err := SaveActiveState(st); err != nil {
		t.Fatal(err)
	}
	rep, err = ReadStatus(now)
	if err != nil {
		t.Fatal(err)
	}
	if !rep.Active || rep.CaseID != "SUP-9" || rep.NotAfter != "2026-11-24T14:00:00Z" {
		t.Fatalf("open: %+v", rep)
	}
	// Past not_after it reports closed but leaves closing to the expiry timer.
	rep, err = ReadStatus(now.Add(3 * time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if rep.Active {
		t.Fatalf("expired window reported open: %+v", rep)
	}
	if _, err := os.Stat(os.Getenv("AMASTAN_BREAKGLASS_SSH_CTL")); !os.IsNotExist(err) {
		t.Fatalf("ReadStatus ran ssh/systemctl commands after expiry (err=%v)", err)
	}
}
