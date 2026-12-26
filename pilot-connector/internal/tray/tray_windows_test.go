//go:build windows

package tray

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W10 A30 (pinned by name by W10's tests/scripts/test_w10_a29_agent_side_carried.py): the tray's
// clipboard and print watchers run only while the DLP policy the tray gets over the pipe has that
// channel on, stop when it goes off, and are re-checked on every health answer. This drives the
// Windows wiring (startSessionChannels, handleIPCNotify, onServiceGone) with fake watchers.
func TestTrayWatchersRunOnlyWhileDLPChannelOn(t *testing.T) {
	clip, prt := &fakeWatch{}, &fakeWatch{}
	saved := sessionWatchers
	sessionWatchers = func(func(dlp.Event)) map[string]func(context.Context) {
		return map[string]func(context.Context){"clipboard": clip.run, "print": prt.run}
	}
	savedOpen := openNotice
	openNotice = func() { t.Error("no activity block was sent: the notice must not open") }
	t.Cleanup(func() {
		onServiceGone()
		sessionWatchers, openNotice = saved, savedOpen
	})

	startSessionChannels()
	time.Sleep(30 * time.Millisecond)
	waitWatch(t, "clipboard at tray start", clip, 0, 0)
	waitWatch(t, "print at tray start", prt, 0, 0)

	health := func(ch *ipc.DLPChannels) {
		body, _ := json.Marshal(ipc.HealthBody{DLPChannels: ch})
		handleIPCNotify(ipc.Message{Type: ipc.TypeHealth, Body: body})
	}
	health(&ipc.DLPChannels{Clipboard: true})
	waitWatch(t, "clipboard on", clip, 1, 1)
	waitWatch(t, "print off", prt, 0, 0)

	health(&ipc.DLPChannels{Clipboard: true, Print: true})
	waitWatch(t, "clipboard kept", clip, 1, 1)
	waitWatch(t, "print on", prt, 1, 1)

	health(&ipc.DLPChannels{Print: true})
	waitWatch(t, "clipboard off", clip, 0, 1)

	health(nil) // an answer with no DLP flags: nothing is on
	waitWatch(t, "print off", prt, 0, 1)

	health(&ipc.DLPChannels{Clipboard: true, Print: true})
	waitWatch(t, "clipboard on again", clip, 1, 2)
	waitWatch(t, "print on again", prt, 1, 2)

	onServiceGone() // the pipe closed: the policy is unknown, so every watcher stops
	waitWatch(t, "clipboard after the pipe closed", clip, 0, 2)
	waitWatch(t, "print after the pipe closed", prt, 0, 2)
}
