//go:build !windows

package app

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// W6F-INSTALL-R6: no DPAPI here, so the enrolment's device token is in clear in state.json. The
// waiting service takes it only from a file nobody but the service user could have written: a
// regular file (no symlink) owned by the service user (root once installed) with mode 0600, in a
// 0700 folder (no symlink) owned by that user.
func init() { clearTokenFileCheck = clearTokenFileTrusted }

func clearTokenFileTrusted(path string) error {
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	file, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	return checkClearTokenFile(path, dir, file, os.Geteuid())
}

// checkClearTokenFile is the rule itself, on the file information of the folder and the file.
func checkClearTokenFile(path string, dir, file os.FileInfo, uid int) error {
	refuse := func(why string) error {
		return fmt.Errorf("%s: a clear device token is taken only from a regular file owned by uid %d with mode 0600 in a 0700 folder owned by uid %d; %s", path, uid, uid, why)
	}
	const bits = os.ModePerm | os.ModeSetuid | os.ModeSetgid | os.ModeSticky
	if dir.Mode()&os.ModeType != os.ModeDir {
		return refuse("its folder is not a plain folder (" + dir.Mode().String() + ")")
	}
	if dir.Mode()&bits != 0o700 {
		return refuse("its folder has mode " + dir.Mode().String())
	}
	if o, ok := ownerUID(dir); !ok || o != uid {
		return refuse(fmt.Sprintf("its folder is owned by uid %d", o))
	}
	if !file.Mode().IsRegular() {
		return refuse("it is not a regular file (" + file.Mode().String() + ")")
	}
	if file.Mode()&bits != 0o600 {
		return refuse("it has mode " + file.Mode().String())
	}
	if o, ok := ownerUID(file); !ok || o != uid {
		return refuse(fmt.Sprintf("it is owned by uid %d", o))
	}
	return nil
}

func ownerUID(fi os.FileInfo) (int, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return -1, false
	}
	return int(st.Uid), true
}
