//go:build linux

package pin

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// W7-LINUX L1 parity row 5: the Linux counterpart of Program Files' ACL. A bundle file is used
// only when it is a plain file (a symlink is not followed), owned by root or by the agent's own
// user (root in service), and not writable by group or other; its directory must be owned the
// same way and not writable by others (a group-writable directory is accepted: with the user
// private groups of Debian and Ubuntu, umask 002, that group is its owner alone). The
// directories above the bundle directory are not checked (the package installs it under /usr,
// which is root's).

// trustedOwner: root, or the user the agent runs as (the tests run as a user).
var trustedOwner = func(uid uint32) bool { return uid == 0 || int(uid) == os.Geteuid() }

// checkOwnedNotWritable: a trusted owner, and none of the write bits in deny.
func checkOwnedNotWritable(path string, fi os.FileInfo, deny os.FileMode) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("%s: owner unknown", path)
	}
	if !trustedOwner(st.Uid) {
		return fmt.Errorf("%s is owned by uid %d, not by root", path, st.Uid)
	}
	if perm := fi.Mode().Perm(); perm&deny != 0 {
		return fmt.Errorf("%s is writable by group or other (mode %#o)", path, perm)
	}
	return nil
}

func assertBundleFileSecure(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%s is a symlink", path)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if err := checkOwnedNotWritable(path, fi, 0o022); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	di, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !di.IsDir() {
		return errors.New(dir + " is not a directory (or is a symlink)")
	}
	return checkOwnedNotWritable(dir, di, 0o002)
}

// AssertFileSecure applies the bundle rule to another file of the bundle (appliance-address.json).
func AssertFileSecure(path string) error { return assertBundleFileSecure(path) }
