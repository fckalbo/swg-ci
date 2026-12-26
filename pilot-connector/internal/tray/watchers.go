package tray

import (
	"context"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W10 A30 (in W7 AS-7): the tray's DLP watchers (clipboard, print) run only while the DLP policy
// the service sends over the pipe has their channel on. Nothing runs at tray start; every health
// answer is checked again; a channel that goes off stops its watcher. The activity sensor never
// starts either of them.

// watcherSet runs one watcher body per channel while that channel is on.
type watcherSet struct {
	mu      sync.Mutex
	run     map[string]func(context.Context)
	live    map[string]context.CancelFunc
	stopped map[string]chan struct{} // closed when the channel's last run returned
}

func newWatcherSet(run map[string]func(context.Context)) *watcherSet {
	return &watcherSet{run: run, live: map[string]context.CancelFunc{}, stopped: map[string]chan struct{}{}}
}

// apply starts the watchers of the channels that are on and stops the others. It never waits: a
// watcher started again begins only after its previous run returned, so two never overlap.
func (w *watcherSet) apply(on map[string]bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for ch, run := range w.run {
		cancel, running := w.live[ch]
		switch {
		case on[ch] && !running:
			ctx, cancel := context.WithCancel(context.Background())
			prev, done := w.stopped[ch], make(chan struct{})
			w.live[ch], w.stopped[ch] = cancel, done
			go func(run func(context.Context)) {
				defer close(done)
				if prev != nil {
					<-prev
				}
				if ctx.Err() == nil {
					run(ctx)
				}
			}(run)
		case !on[ch] && running:
			cancel()
			delete(w.live, ch)
		}
	}
}

// stopAll stops every watcher (the pipe to the service closed: the policy is unknown).
func (w *watcherSet) stopAll() { w.apply(nil) }

// channelsOn names the tray channels the DLP flags have on. No flags: none.
func channelsOn(c *ipc.DLPChannels) map[string]bool {
	if c == nil {
		return map[string]bool{}
	}
	return map[string]bool{domain.DestClipboard: c.Clipboard, domain.DestPrint: c.Print}
}
