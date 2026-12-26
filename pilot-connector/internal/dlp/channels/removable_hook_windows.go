//go:build windows

package channels

// removableReportsWrites: the Windows removable watcher hands each write to the hub before
// anything reads the file (OnFile), so the activity sensor may use it without a content scan.
const removableReportsWrites = true

func attachFileHook(w *RemovableWatcher, on func(FileWrite)) {
	if on == nil {
		return
	}
	w.OnFile = func(path, destClass, label, action string) {
		on(FileWrite{Path: path, DestClass: destClass, DestLabel: label, Action: action})
	}
}
