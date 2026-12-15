package update

import (
	"fmt"
	"os"
	"time"
)

// RefuseError is a pre-check refusal: no writes, caller records audit + failed task.
type RefuseError struct {
	Key string // i18n key hint
	Msg string
}

func (e *RefuseError) Error() string { return e.Msg }

// SharedPreCheck is the single §2 pre-check gate used by console, CLI and the
// API host runner. Every probe is mandatory: a nil or unusable probe refuses
// (fail closed). Callers must not skip this for any production entry point.
func SharedPreCheck(m *Manifest, deps Deps) error {
	return PreCheck(m, deps)
}

// PreCheck runs §2 checks before image load. Any failure → RefuseError, no writes.
// The caller must already hold the update lock when applying; this does not re-check it.
// A probe that is not configured or cannot run refuses (fail closed).
func PreCheck(m *Manifest, deps Deps) error {
	if m == nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: "update: manifest missing for pre-check"}
	}
	if deps.FreeBytes == nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: "update: free-space probe not configured"}
	}
	free, err := deps.FreeBytes("/")
	if err != nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: fmt.Sprintf("update: disk probe failed: %v", err)}
	}
	need := uint64(m.SizeBytes) + uint64(m.SizeBytes) + DiskReserveBytes
	if free < need {
		return &RefuseError{
			Key: "update.refuseHealth",
			Msg: fmt.Sprintf("update: insufficient free space: have %d need %d", free, need),
		}
	}

	if deps.EdgeReady == nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: "update: health probe not configured"}
	}
	ok, err := deps.EdgeReady()
	if err != nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: fmt.Sprintf("update: health probe failed: %v", err)}
	}
	if !ok {
		return &RefuseError{Key: "update.refuseHealth", Msg: "update: appliance is not healthy enough to update"}
	}

	if deps.LatestBackupAt == nil {
		return &RefuseError{Key: "update.refuseNoBackup", Msg: "update: backup probe not configured"}
	}
	at, ok, err := deps.LatestBackupAt()
	if err != nil {
		return &RefuseError{Key: "update.refuseNoBackup", Msg: fmt.Sprintf("update: backup probe failed: %v", err)}
	}
	now := time.Now()
	if deps.Now != nil {
		now = deps.Now()
	}
	if !ok {
		return &RefuseError{Key: "update.refuseNoBackup", Msg: "update: make a configuration backup first"}
	}
	age := now.Sub(at)
	if age > time.Duration(BackupMaxAge)*time.Second {
		return &RefuseError{
			Key: "update.refuseNoBackup",
			Msg: fmt.Sprintf("update: safety backup older than %d minutes", BackupMaxAge/60),
		}
	}

	if deps.CAOK == nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: "update: CA probe not configured"}
	}
	ok, detail := deps.CAOK()
	if !ok {
		return &RefuseError{Key: "update.refuseHealth", Msg: fmt.Sprintf("update: CA not usable: %s", detail)}
	}

	if deps.LicenceOK == nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: "update: licence probe not configured"}
	}
	ok, detail = deps.LicenceOK()
	if !ok {
		return &RefuseError{Key: "update.refuseHealth", Msg: fmt.Sprintf("update: licence refused: %s", detail)}
	}

	if deps.HAPeerOK == nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: "update: HA peer probe not configured"}
	}
	ok, detail = deps.HAPeerOK()
	if !ok {
		return &RefuseError{Key: "update.refuseHealth", Msg: fmt.Sprintf("update: HA peer not ready: %s", detail)}
	}

	if deps.InstalledEdition == nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: "update: edition probe not configured"}
	}
	ed, err := deps.InstalledEdition()
	if err != nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: err.Error()}
	}
	if ed != m.Edition {
		return &RefuseError{
			Key: "update.refuseHealth",
			Msg: fmt.Sprintf("update: edition mismatch: appliance=%s bundle=%s", ed, m.Edition),
		}
	}
	return nil
}

// AcquireLock creates the lock file exclusively.
func AcquireLock() error {
	if err := EnsureLayout(); err != nil {
		return err
	}
	f, err := os.OpenFile(LockPath(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: "update: another update/rollback holds the lock"}
	}
	_, _ = f.WriteString(fmt.Sprintf("pid=%d\n", os.Getpid()))
	return f.Close()
}

// ReleaseLock removes the lock file.
func ReleaseLock() error {
	err := os.Remove(LockPath())
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
