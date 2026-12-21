//go:build linux

package state

import (
	"fmt"
	"os"
	"syscall"
)

// LinuxStateDir is the machine-wide state of the Linux agent (the counterpart of
// ProgramData\AI-SWG\pilot on Windows): root-owned, 0700. The systemd unit sets PILOT_STATE_DIR to
// it as well.
const LinuxStateDir = "/var/lib/amastan-agent"

// On Linux the state is never taken from a home folder (the ~/.config fallback of Dir is for
// development builds on other systems). Nothing is migrated from user homes.
func init() {
	if os.Getenv("PILOT_STATE_DIR") == "" {
		_ = os.Setenv("PILOT_STATE_DIR", LinuxStateDir)
	}
}

// EnsurePrivateDir makes dir an owner-only directory of the calling user: created 0700 when
// missing, tightened to 0700 when it is ours and wider. A symlink, a non-directory or a directory
// owned by another user is refused and left as it is.
func EnsurePrivateDir(dir string) error {
	if err := os.Mkdir(dir, 0o700); err != nil && !os.IsExist(err) {
		return fmt.Errorf("state dir %s: %w", dir, err)
	}
	fi, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("state dir %s: %w", dir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("state dir %s is a symlink: refused", dir)
	}
	if !fi.IsDir() {
		return fmt.Errorf("state dir %s is not a directory: refused", dir)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("state dir %s: no owner information", dir)
	}
	if euid := uint32(os.Geteuid()); st.Uid != euid {
		return fmt.Errorf("state dir %s is owned by uid %d, not by this agent (uid %d): refused", dir, st.Uid, euid)
	}
	if fi.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("state dir %s: %w", dir, err)
		}
	}
	return nil
}
