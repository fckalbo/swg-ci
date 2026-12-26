//go:build !windows

package channels

// No WTS session list off Windows: the hub leaves the user each watcher names (the Linux removable
// watcher names the drive's user) and looks for sync folders in the process's own home folder.
func systemSessions() SessionLister { return nil }
