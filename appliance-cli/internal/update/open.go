package update

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

const openUntrustedFlags = unix.O_RDONLY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC

// openUntrustedUnder opens rel under root without following any symlink in any
// path component. Prefer openat2(RESOLVE_NO_SYMLINKS|RESOLVE_BENEATH); fall back
// to a component-wise Lstat walk from root then O_NOFOLLOW|O_NONBLOCK open.
// The opened fd must be a regular file (FIFO/socket/device/dir refused after
// Fstat without blocking).
func openUntrustedUnder(root, rel string) (*os.File, error) {
	root = filepath.Clean(root)
	rel = filepath.Clean(rel)
	if err := validateRelUnderRoot(rel); err != nil {
		return nil, err
	}

	dirfd, err := unix.Open(root, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dirfd)

	how := &unix.OpenHow{
		Flags:   uint64(openUntrustedFlags),
		Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_BENEATH,
	}
	fd, err := unix.Openat2(dirfd, rel, how)
	if err != nil {
		if err == unix.ENOSYS {
			return openUntrustedUnderLstat(root, rel)
		}
		return nil, err
	}
	return finishUntrustedOpen(fd, filepath.Join(root, rel))
}

// openUntrustedFile opens an absolute path with O_RDONLY|O_NOFOLLOW|O_NONBLOCK|
// O_CLOEXEC and refuses anything that is not a regular file on the opened fd.
// Prefer openUntrustedUnder when a bundle/stage root is known so intermediate
// symlink components are also refused.
func openUntrustedFile(path string) (*os.File, error) {
	fd, err := unix.Open(path, openUntrustedFlags, 0)
	if err != nil {
		return nil, err
	}
	return finishUntrustedOpen(fd, path)
}

func openUntrustedUnderLstat(root, rel string) (*os.File, error) {
	if err := refuseSymlinkComponents(root, rel); err != nil {
		return nil, err
	}
	path := filepath.Join(root, rel)
	fd, err := unix.Open(path, openUntrustedFlags, 0)
	if err != nil {
		return nil, err
	}
	return finishUntrustedOpen(fd, path)
}

func finishUntrustedOpen(fd int, path string) (*os.File, error) {
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("update: refusing non-regular file %s", path)
	}
	return os.NewFile(uintptr(fd), path), nil
}

func validateRelUnderRoot(rel string) error {
	if rel == "" || rel == "." {
		return fmt.Errorf("update: empty relative path")
	}
	if filepath.IsAbs(rel) {
		return fmt.Errorf("update: bad relative path %q", rel)
	}
	clean := filepath.Clean(rel)
	if clean == ".." || strings.HasPrefix(clean, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("update: bad relative path %q", rel)
	}
	return nil
}

// refuseSymlinkComponents Lstats every component of rel under root and refuses
// any symlink (fallback when openat2 is unavailable).
func refuseSymlinkComponents(root, rel string) error {
	root = filepath.Clean(root)
	fi, err := os.Lstat(root)
	if err != nil {
		return err
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("update: refusing symlink at %s", root)
	}
	cur := root
	for _, part := range strings.Split(filepath.Clean(rel), string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return fmt.Errorf("update: bad relative path %q", rel)
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			return err
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("update: refusing symlink at %s", cur)
		}
	}
	return nil
}
