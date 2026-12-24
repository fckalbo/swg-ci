package update

import (
	"fmt"
	"os"
	"strings"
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
	// Update root volume (bundle copies + margin) and Docker volume (loaded images + reserve), each
	// on its own filesystem: see freespace.go.
	if err := checkFreeSpace(m.SizeBytes, deps); err != nil {
		return err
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

// Warning is a pre-check finding that never refuses the update (Key is an i18n key hint).
type Warning struct {
	Key string
	Msg string
}

// PreCheckWarnings lists what the operator should know before updating. Unlike PreCheck it never
// refuses; a probe that is missing or cannot run is reported in plain words, never silently.
func PreCheckWarnings(m *Manifest, deps Deps) []Warning {
	_ = m
	var out []Warning
	if w, ok := directoryWarning(deps); ok {
		out = append(out, w)
	}
	return out
}

// directoryWarning (W9-4 §7.1): after the update, company sign-in reaches the directory from the
// management address. Say so by name when a domain controller does not answer from it.
func directoryWarning(deps Deps) (Warning, bool) {
	unchecked := Warning{
		Key: "update.warnDirectoryUnchecked",
		Msg: "The update could not check whether your company directory answers from the management address. " +
			"After the update, look at Health > Company directory; if it is red, allow the management address " +
			"in the firewall on the LDAP ports (389 or 636).",
	}
	if deps.DirectoryFromMgmt == nil {
		return unchecked, true
	}
	p, err := deps.DirectoryFromMgmt()
	if err != nil {
		return unchecked, true
	}
	if !p.Applicable || p.Reachable {
		return Warning{}, false
	}
	ip := strings.TrimSpace(p.MgmtIP)
	if ip == "" {
		ip = "(not set)"
	}
	return Warning{
		Key: "update.warnDirectoryFromMgmt",
		Msg: fmt.Sprintf(
			"After this update, company sign-in reaches your directory from the management address %s. "+
				"These domain controllers did not answer from it: %s. Allow %s in the firewall on the LDAP ports "+
				"(389 or 636), or company sign-in stops after the update.",
			ip, strings.Join(p.Unreached, ", "), ip),
	}, true
}

// AcquireLock creates the lock file exclusively. It records the holder's pid and this boot's id
// (BootID), so boot recovery can tell a lock whose holder died with an earlier boot.
func AcquireLock() error {
	if err := EnsureLayout(); err != nil {
		return err
	}
	f, err := os.OpenFile(LockPath(), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: "update: another update/rollback holds the lock"}
	}
	_, _ = f.WriteString(fmt.Sprintf("pid=%d\nboot_id=%s\n", os.Getpid(), BootID()))
	return f.Close()
}

// bootIDPath is the kernel's random id of the running boot.
const bootIDPath = "/proc/sys/kernel/random/boot_id"

// BootID is the running boot's id ("" when it cannot be read).
func BootID() string {
	raw, err := readUntrustedFile(bootIDPath, 128)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(raw))
}

// clearLockFromAnEarlierBoot removes the update lock when it records a boot other than this one:
// its holder died with that boot (power loss), so boot recovery could never run. A lock that
// records no boot id (written before ids were), or this boot's, or that cannot be read as a
// regular file, stays (fail closed: recovery is then refused as before).
func clearLockFromAnEarlierBoot() {
	raw, err := readCappedUnder(Root(), "lock", 4096)
	if err != nil {
		return
	}
	held := ""
	for _, line := range strings.Split(string(raw), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "boot_id="); ok {
			held = strings.TrimSpace(v)
		}
	}
	now := BootID()
	if held == "" || now == "" || held == now {
		return
	}
	// os.Remove unlinks the entry itself (a link swapped in meanwhile is removed, never followed).
	if err := os.Remove(LockPath()); err != nil && !os.IsNotExist(err) {
		cleanupf("lock from an earlier boot (%s): %v", held, err)
		return
	}
	cleanupf("removed the update lock left by an earlier boot (%s)", held)
}

// ReleaseLock removes the lock file.
func ReleaseLock() error {
	err := os.Remove(LockPath())
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
