//go:build !windows

package channels

// Off Windows the removable watcher builds its own scanned DLP events (the Linux one names the
// drive's user): DLP uses it as before, and the activity sensor does not (Linux USB rows are AS-11).
const removableReportsWrites = false

func attachFileHook(*RemovableWatcher, func(FileWrite)) {}
