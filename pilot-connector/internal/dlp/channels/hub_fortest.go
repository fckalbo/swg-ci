package channels

import (
	"context"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
)

// Runner is a running watcher: it stops when its context ends.
type Runner interface {
	Run(ctx context.Context)
}

// TestWatchers replaces the OS watchers (and the activity hash) of a hub, for the wiring tests of
// other packages (the service's app tests, W7 integration). Product code never calls NewHubForTest.
type TestWatchers struct {
	Removable func(onEvent func(dlp.Event), onFile func(FileWrite)) Runner // hands writes to onFile
	Sync      func(roots []string, sessions SessionLister, onFile func(FileWrite)) Runner
	Share     func(onEvent func(dlp.Event)) Runner
	// Hash replaces the activity row's hash (never a content scan). Nil: the real one.
	Hash func(path string, max int64) (sum string, size int64, status string)
}

// NewHubForTest is a hub on fake watchers and a fake session list. Tests only.
func NewHubForTest(onEvent EventHandler, w TestWatchers, sessions SessionLister) *Hub {
	h := newHub(onEvent, watcherKit{
		removable:       func(onEvent func(dlp.Event), onFile func(FileWrite)) runner { return w.Removable(onEvent, onFile) },
		removableWrites: true,
		sync: func(roots []string, sessions SessionLister, onFile func(FileWrite)) runner {
			return w.Sync(roots, sessions, onFile)
		},
		share: func(onEvent func(dlp.Event)) runner { return w.Share(onEvent) },
	}, sessions)
	if w.Hash != nil {
		h.hashFile = w.Hash
	}
	return h
}
