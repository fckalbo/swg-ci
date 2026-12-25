package update

// W9 item 7 rebase round, C (RULINGS (CTO) W9 ITEM 7 GROK ROUND, P3 host-file symlinks): the host
// files an update's refresh records, installs and a rollback restores are reached beneath the live
// root without following a symlink: every directory on the way is opened O_DIRECTORY|O_NOFOLLOW
// (safefs), a file is opened once O_NOFOLLOW and its fstat used (no Lstat then ReadFile), written
// to a temp file and renamed over its name (a link there is replaced, never written through),
// and removed with unlinkat (a link itself, never its target). A symlinked directory is refused.

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/safefs"
)

// HostFile is a host file read without following a symlink.
type HostFile struct {
	Exists   bool
	Body     []byte
	Mode     uint32 // the permission and special bits
	UID, GID int
}

// openHostDir opens the directory of host path p beneath the live root (create: making a missing
// one 0755). A missing directory matches os.ErrNotExist (only without create).
func openHostDir(p string, create bool) (int, string, error) {
	if err := validHostPath(p); err != nil {
		return -1, "", err
	}
	rootFd, err := safefs.OpenDir(filepath.Clean(priv.LiveRoot()))
	if err != nil {
		return -1, "", fmt.Errorf("update: host file %s: the live root: %w", p, err)
	}
	defer unix.Close(rootFd)
	rel := strings.TrimPrefix(path.Dir(p), "/")
	var fd int
	if create {
		fd, _, err = safefs.MkdirAllAt(rootFd, rel, 0o755)
	} else {
		fd, _, err = safefs.OpenDirAt(rootFd, rel)
	}
	if err != nil {
		return -1, "", fmt.Errorf("update: host file %s: %w", p, err)
	}
	return fd, path.Base(p), nil
}

// ReadHostFile reads host path p (a regular file of at most max bytes) without following a symlink
// on the way or at the file; a missing file (or directory) is Exists false.
func ReadHostFile(p string, max int64) (HostFile, error) {
	dirFd, name, err := openHostDir(p, false)
	if errors.Is(err, os.ErrNotExist) {
		return HostFile{}, nil
	}
	if err != nil {
		return HostFile{}, err
	}
	defer unix.Close(dirFd)
	f, st, err := safefs.OpenFileAt(dirFd, name)
	if errors.Is(err, unix.ENOENT) {
		return HostFile{}, nil
	}
	if err != nil {
		return HostFile{}, fmt.Errorf("update: host file %s: not a regular file reached without a symlink: %w", p, err)
	}
	defer f.Close()
	if st.Size > max {
		return HostFile{}, fmt.Errorf("update: host file %s: larger than %d bytes", p, max)
	}
	body, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return HostFile{}, fmt.Errorf("update: host file %s: %w", p, err)
	}
	if int64(len(body)) > max {
		return HostFile{}, fmt.Errorf("update: host file %s: larger than %d bytes", p, max)
	}
	return HostFile{Exists: true, Body: body, Mode: st.Mode & 0o7777, UID: int(st.Uid), GID: int(st.Gid)}, nil
}

// WriteHostFile puts body at host path p (mode with its special bits; the owner uid:gid as root
// when both are >= 0) through a temp file renamed over p, then fsyncs the directory.
func WriteHostFile(p string, body []byte, mode uint32, uid, gid int) error {
	dirFd, name, err := openHostDir(p, true)
	if err != nil {
		return err
	}
	defer unix.Close(dirFd)
	perm := uint32(os.FileMode(mode&0o777) | goModeBits(mode))
	if err := safefs.ReplaceFileAt(dirFd, name, strings.NewReader(string(body)), perm, uid, gid, nil); err != nil {
		return fmt.Errorf("update: host file %s: %w", p, err)
	}
	return unix.Fsync(dirFd)
}

// RemoveHostFile removes host path p (a link itself, never its target); a missing one is fine.
func RemoveHostFile(p string) error {
	dirFd, name, err := openHostDir(p, false)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer unix.Close(dirFd)
	if err := safefs.RemoveFileAt(dirFd, name); err != nil {
		return fmt.Errorf("update: host file %s: %w", p, err)
	}
	return unix.Fsync(dirFd)
}

// OpenUntrustedUnder opens root/rel read-only without following a symlink in any component of rel
// (openat2 RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH), refusing anything but a regular file. amastan-priv
// reads the refresh's sources under the install root with it.
func OpenUntrustedUnder(root, rel string) (*os.File, error) { return openUntrustedUnder(root, rel) }
