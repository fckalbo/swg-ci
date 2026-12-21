//go:build linux

package channels

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"os/user"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/content"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W7-LINUX L5 item 3 (parity row 13): the clipboard, detect and flag only, X11 only.
//
// Like the Windows tray, the watcher runs in the user's session: the session helper (L4) calls
// RunSessionClipboard with its socket connection. On X11 it follows the CLIPBOARD owner (XFixes
// selection events), reads the text it offers (at most 64 KiB is scanned, in memory: the text is
// never written to disk and never leaves the PC; the event carries its size and what the scan
// matched) and sends the Windows event (dest_class "clipboard", action "copy").
// On Wayland a background program cannot watch the clipboard: the channel says
// dlp_clipboard:unsupported_wayland, never on.
// Log-only: Enforce is ignored and the clipboard is never cleared or taken over (on Windows,
// SWG_DLP_ENFORCE=1 clears it; that is not carried over).

const (
	clipboardScanBytes = 64 * 1024
	sessionStatusEvery = time.Minute
)

// ClipboardSource is the session's clipboard as the helper's display connection sees it.
type ClipboardSource interface {
	// Next waits for the clipboard's next new owner (a copy) and returns the text it offers: at
	// most max bytes of it, and the full size. ok is false when the copy is not text.
	Next(ctx context.Context, max int) (text string, size int64, ok bool, err error)
	Close() error
}

// clipboardStatusError carries the status a failed open means ("unsupported_no_xfixes", ...).
type clipboardStatusError struct {
	status string
	err    error
}

func (e *clipboardStatusError) Error() string { return e.status + ": " + e.err.Error() }

// ClipboardWatcher watches the session's clipboard.
type ClipboardWatcher struct {
	OnEvent func(dlp.Event)
	Enforce bool // ignored: the Linux channel is log-only
	// OnStatus hears the channel's status: on, unsupported_<reason> or error_<reason>.
	OnStatus func(status string)

	getenv func(string) string
	open   func(getenv func(string) string) (ClipboardSource, error)
	user   func() string
	retry  time.Duration
}

func NewClipboardWatcher(on func(dlp.Event), enforce bool) *ClipboardWatcher {
	return &ClipboardWatcher{
		OnEvent: on,
		Enforce: enforce,
		getenv:  os.Getenv,
		open:    openX11Clipboard,
		user:    sessionUser,
		retry:   30 * time.Second,
	}
}

func sessionUser() string {
	if u, err := user.Current(); err == nil {
		return u.Username
	}
	return ""
}

// clipboardDisplay says why this session's clipboard cannot be watched, or "" on a local X11
// display. Wayland wins over DISPLAY: Xwayland's clipboard follows the focused X client only.
func clipboardDisplay(getenv func(string) string) string {
	if getenv("WAYLAND_DISPLAY") != "" || strings.EqualFold(getenv("XDG_SESSION_TYPE"), "wayland") {
		return "unsupported_wayland"
	}
	d := getenv("DISPLAY")
	if d == "" {
		return "unsupported_no_display"
	}
	if _, ok := localDisplayNumber(d); !ok {
		return "unsupported_remote_display" // an X display over TCP (ssh -X, a remote host)
	}
	return ""
}

func (w *ClipboardWatcher) status(s string) {
	if w.OnStatus != nil {
		w.OnStatus(s)
	}
}

func (w *ClipboardWatcher) wait(ctx context.Context) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(w.retry):
		return true
	}
}

func (w *ClipboardWatcher) Run(ctx context.Context) {
	if why := clipboardDisplay(w.getenv); why != "" {
		w.status(why)
		<-ctx.Done() // the session's display server does not change under a running helper
		return
	}
	for ctx.Err() == nil {
		src, err := w.open(w.getenv)
		if err != nil {
			var se *clipboardStatusError
			if errors.As(err, &se) {
				w.status(se.status)
			} else {
				w.status("error_x11_connect")
			}
			log.Printf("swg-agent dlp clipboard: %v", err)
			if !w.wait(ctx) {
				return
			}
			continue
		}
		w.status(StatusOn)
		w.follow(ctx, src)
		_ = src.Close()
		if ctx.Err() != nil {
			return
		}
		w.status("error_x11_lost")
		if !w.wait(ctx) {
			return
		}
	}
}

func (w *ClipboardWatcher) follow(ctx context.Context, src ClipboardSource) {
	for {
		text, size, ok, err := src.Next(ctx, clipboardScanBytes)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("swg-agent dlp clipboard: %v", err)
			}
			return
		}
		if !ok {
			continue // not text (an image, files): skipped, as on Windows
		}
		sig, label := content.PrimaryHit(content.ScanText(text, clipboardScanBytes))
		ev := dlp.Event{
			CorrelationID: dlp.NewCorrelationID(),
			Path:          "clipboard://text",
			FileName:      "clipboard.txt",
			FileSize:      size,
			DestClass:     domain.DestClipboard,
			DestLabel:     "clipboard",
			Action:        "copy",
			OccurredAt:    time.Now().UTC().Format(time.RFC3339),
			LocalUser:     w.user(),
			Label:         label,
			ContentHit:    sig,
		}
		if w.OnEvent != nil {
			w.OnEvent(ev)
		}
	}
}

// --- the session helper's contract (L4 wires it) ---

// Caller is the helper's connection to the service socket (*ipc.Client).
type Caller interface {
	Call(msg ipc.Message) error
}

// Swapped by tests.
var (
	sessionGetenv = os.Getenv
	sessionOpen   = openX11Clipboard
)

// RunSessionClipboard is what the session helper runs for the clipboard channel, until ctx ends:
// each copy goes to the service as "dlp.event" (the Windows tray's message), and the channel's
// status as "dlp.channel.status" {"channel":"dlp_clipboard","status":…} when it changes and every
// minute (the service counts a report for SessionReportTTL). The service ties both to the
// kernel's uid of the connection.
func RunSessionClipboard(ctx context.Context, c Caller) {
	var mu sync.Mutex
	last := ""
	send := func(st string) {
		body, _ := json.Marshal(ipc.DLPChannelStatus{Channel: ChannelClipboard, Status: st})
		_ = c.Call(ipc.Message{Type: ipc.TypeDLPChannelStatus, Body: body})
	}
	w := NewClipboardWatcher(func(ev dlp.Event) {
		raw, err := json.Marshal(ev)
		if err == nil {
			_ = c.Call(ipc.Message{Type: ipc.TypeDLPEvent, Body: raw})
		}
	}, false)
	w.getenv, w.open = sessionGetenv, sessionOpen
	w.OnStatus = func(st string) {
		mu.Lock()
		last = st
		mu.Unlock()
		send(st)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		w.Run(ctx)
	}()
	t := time.NewTicker(sessionStatusEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			<-done
			return
		case <-t.C:
			mu.Lock()
			st := last
			mu.Unlock()
			if st != "" {
				send(st)
			}
		}
	}
}
