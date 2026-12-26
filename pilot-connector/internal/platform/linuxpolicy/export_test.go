//go:build linux

package linuxpolicy

import "os"

// SetSyncForTest replaces the file and folder sync of every policy write (N3) for one test: file
// gets the temporary file's path before the rename, dir the folder after it. It returns the undo.
func SetSyncForTest(file func(tmp string) error, dir func(dir string) error) (restore func()) {
	oldFile, oldDir := syncFile, syncDir
	syncFile = func(f *os.File) error { return file(f.Name()) }
	syncDir = dir
	return func() { syncFile, syncDir = oldFile, oldDir }
}
