//go:build windows

package channels

import (
	"context"
	"os"
	"time"
	"unsafe"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/content"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"golang.org/x/sys/windows"
)

var (
	user32                         = windows.NewLazySystemDLL("user32.dll")
	procGetClipboardSequenceNumber = user32.NewProc("GetClipboardSequenceNumber")
	procOpenClipboard              = user32.NewProc("OpenClipboard")
	procCloseClipboard             = user32.NewProc("CloseClipboard")
	procIsClipboardFormatAvailable = user32.NewProc("IsClipboardFormatAvailable")
	procGetClipboardData           = user32.NewProc("GetClipboardData")
	kernel32Clipboard              = windows.NewLazySystemDLL("kernel32.dll")
	procGlobalLock                 = kernel32Clipboard.NewProc("GlobalLock")
	procGlobalUnlock               = kernel32Clipboard.NewProc("GlobalUnlock")
)

const cfUnicodeText = 13

// ClipboardWatcher polls clipboard sequence numbers (interactive session helper / tray). Detect and
// flag only: it never clears or changes the clipboard (W10 A25), and it scans the text in memory,
// never in a temporary file. The tray runs it only while the DLP policy has the clipboard channel
// on (W10 A30).
type ClipboardWatcher struct {
	OnEvent func(dlp.Event)
}

func NewClipboardWatcher(on func(dlp.Event)) *ClipboardWatcher {
	return &ClipboardWatcher{OnEvent: on}
}

func (w *ClipboardWatcher) Run(ctx context.Context) {
	var last uintptr
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			seq, _, _ := procGetClipboardSequenceNumber.Call()
			if seq == 0 || seq == last {
				continue
			}
			last = seq
			text, ok := readClipboardText()
			if !ok || text == "" {
				continue
			}
			sig, label := content.PrimaryHit(content.ScanText(text, clipboardScanBytes))
			ev := dlp.Event{
				CorrelationID: dlp.NewCorrelationID(),
				Path:          "clipboard://text",
				FileName:      "clipboard.txt",
				FileSize:      int64(len(text)),
				DestClass:     domain.DestClipboard,
				DestLabel:     "clipboard",
				Action:        "copy",
				OccurredAt:    time.Now().UTC().Format(time.RFC3339),
				LocalUser:     os.Getenv("USERNAME"),
				Label:         label,
				ContentHit:    sig,
			}
			if w.OnEvent != nil {
				w.OnEvent(ev)
			}
		}
	}
}

func readClipboardText() (string, bool) {
	r, _, _ := procOpenClipboard.Call(0)
	if r == 0 {
		return "", false
	}
	defer procCloseClipboard.Call()
	avail, _, _ := procIsClipboardFormatAvailable.Call(cfUnicodeText)
	if avail == 0 {
		return "", false
	}
	h, _, _ := procGetClipboardData.Call(cfUnicodeText)
	if h == 0 {
		return "", false
	}
	p, _, _ := procGlobalLock.Call(h)
	if p == 0 {
		return "", false
	}
	defer procGlobalUnlock.Call(h)
	return windows.UTF16PtrToString((*uint16)(unsafe.Pointer(p))), true
}
