package tray

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W10 A30 in W7 AS-7: the tray's clipboard and print watchers run only while the DLP policy the
// service sends over the pipe has that channel on, stop when it goes off, and are re-checked on
// every health answer. The portable start/stop decision; tray_windows_test.go drives the wiring.

// fakeWatch is a watcher body that records whether it runs.
type fakeWatch struct {
	mu      sync.Mutex
	running int
	starts  int
}

func (f *fakeWatch) run(ctx context.Context) {
	f.mu.Lock()
	f.running++
	f.starts++
	f.mu.Unlock()
	<-ctx.Done()
	f.mu.Lock()
	f.running--
	f.mu.Unlock()
}

func (f *fakeWatch) state() (running, starts int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.running, f.starts
}

func waitWatch(t *testing.T, what string, f *fakeWatch, running, starts int) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for {
		r, s := f.state()
		if r == running && s == starts {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s: running=%d starts=%d, want %d %d", what, r, s, running, starts)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func newFakeSet() (*watcherSet, *fakeWatch, *fakeWatch) {
	clip, prt := &fakeWatch{}, &fakeWatch{}
	return newWatcherSet(map[string]func(context.Context){"clipboard": clip.run, "print": prt.run}), clip, prt
}

func TestNoWatcherRunsBeforeTheServiceSaysAChannelIsOn(t *testing.T) {
	set, clip, prt := newFakeSet()
	_ = set
	time.Sleep(30 * time.Millisecond)
	waitWatch(t, "clipboard at start", clip, 0, 0)
	waitWatch(t, "print at start", prt, 0, 0)
	set.apply(channelsOn(nil)) // a health answer with no DLP flags: nothing on
	time.Sleep(30 * time.Millisecond)
	waitWatch(t, "clipboard, no flags", clip, 0, 0)
	waitWatch(t, "print, no flags", prt, 0, 0)
}

func TestEachWatcherFollowsItsChannel(t *testing.T) {
	set, clip, prt := newFakeSet()
	set.apply(channelsOn(&ipc.DLPChannels{Clipboard: true}))
	waitWatch(t, "clipboard on", clip, 1, 1)
	waitWatch(t, "print off", prt, 0, 0)

	set.apply(channelsOn(&ipc.DLPChannels{Clipboard: true, Print: true})) // a refresh: no second clipboard
	waitWatch(t, "clipboard still once", clip, 1, 1)
	waitWatch(t, "print on", prt, 1, 1)

	set.apply(channelsOn(&ipc.DLPChannels{Print: true}))
	waitWatch(t, "clipboard off", clip, 0, 1)
	waitWatch(t, "print still on", prt, 1, 1)

	set.apply(channelsOn(&ipc.DLPChannels{}))
	waitWatch(t, "print off", prt, 0, 1)

	set.apply(channelsOn(&ipc.DLPChannels{Clipboard: true}))
	waitWatch(t, "clipboard on again", clip, 1, 2)
	set.stopAll()
	waitWatch(t, "stopAll", clip, 0, 2)
}

// Off then on at once: the new run starts only after the old one returned (never two at a time).
func TestARestartWaitsForThePreviousRun(t *testing.T) {
	var mu sync.Mutex
	live, most := 0, 0
	slow := func(ctx context.Context) {
		mu.Lock()
		live++
		if live > most {
			most = live
		}
		mu.Unlock()
		<-ctx.Done()
		time.Sleep(50 * time.Millisecond) // a watcher's last poll
		mu.Lock()
		live--
		mu.Unlock()
	}
	set := newWatcherSet(map[string]func(context.Context){"clipboard": slow})
	for i := 0; i < 5; i++ {
		set.apply(map[string]bool{"clipboard": true})
		time.Sleep(5 * time.Millisecond)
		set.apply(map[string]bool{"clipboard": false})
	}
	set.apply(map[string]bool{"clipboard": true})
	time.Sleep(400 * time.Millisecond)
	set.stopAll()
	mu.Lock()
	defer mu.Unlock()
	if most != 1 {
		t.Fatalf("%d clipboard watchers ran at the same time", most)
	}
}

func TestChannelsOnNamesOnlyTheTrayChannels(t *testing.T) {
	if got := channelsOn(&ipc.DLPChannels{Clipboard: true, Print: true}); !got["clipboard"] || !got["print"] || len(got) != 2 {
		t.Fatalf("%v", got)
	}
	if got := channelsOn(nil); got["clipboard"] || got["print"] {
		t.Fatalf("nil flags: %v", got)
	}
}
