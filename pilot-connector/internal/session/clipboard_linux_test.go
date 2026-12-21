//go:build linux

package session

import (
	"encoding/json"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W7-LINUX L7 item 1 (merge loose end, parity row 13): the session helper runs L5's clipboard
// watch (channels.RunSessionClipboard) on its socket connection. Without it no helper ever reports
// the clipboard and the service says dlp_clipboard:unsupported_no_session for every PC, even on
// X11 where the channel works.
//
// The test session is Wayland (set in the process environment, which is what the watch reads), so
// the watch reports unsupported_wayland at once and never opens a display: no test touches the
// host's X server.
func TestHelperRunsTheClipboardWatchAndReportsItsStatus(t *testing.T) {
	t.Setenv("WAYLAND_DISPLAY", "wayland-test")
	t.Setenv("XDG_SESSION_TYPE", "wayland")
	t.Setenv("DISPLAY", "")
	s := newTestService(t)
	startHelper(t, s, newFakeSys(), nil)
	waitFor(t, "the clipboard channel status", func() bool { return len(s.messages(ipc.TypeDLPChannelStatus)) > 0 })
	var st ipc.DLPChannelStatus
	if err := json.Unmarshal(s.messages(ipc.TypeDLPChannelStatus)[0].Body, &st); err != nil {
		t.Fatal(err)
	}
	if st.Channel != "dlp_clipboard" || st.Status != "unsupported_wayland" {
		t.Fatalf("status %+v, want dlp_clipboard unsupported_wayland", st)
	}
	if _, ok := s.peerOf(ipc.TypeDLPChannelStatus); !ok {
		t.Fatal("the status came without the connection's peer")
	}
}
