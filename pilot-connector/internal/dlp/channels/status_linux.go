//go:build linux

package channels

import (
	"fmt"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7-LINUX L5 (parity row 13): each Linux DLP channel says what it really does. The heartbeat
// and the ack carry "<channel>:<status>" in their refused list for every channel that is not
// "on" while DLP visibility asks for it:
//
//	dlp_removable  removable drives (udisks2, else /proc/self/mountinfo + sysfs), in the service
//	dlp_print      CUPS jobs (IPP Get-Jobs on the local cupsd socket), in the service
//	dlp_clipboard  the X11 clipboard, in the user's session helper (L4), reported over the socket
//
// A status is "on", "unsupported_<reason>" (the system cannot do it: Wayland, no CUPS, a remote
// CUPS server) or "error_<reason>" (it should work and does not). "on" is said by silence: the
// channel has no code. Nothing is ever reported as on that was not seen to work, and every
// channel is detect-and-flag only (no channel blocks, ejects, deletes or clears anything).

const (
	ChannelRemovable = "dlp_removable"
	ChannelPrint     = "dlp_print"
	ChannelClipboard = "dlp_clipboard"

	StatusOn = "on"

	// statusNotStarted: visibility is on but the channel has not reported yet (the service
	// starts its sensors after the first ack of a desired state).
	statusNotStarted = "error_not_started"
	// statusNoSession: no session helper reported the clipboard in the last SessionReportTTL.
	statusNoSession = "unsupported_no_session"

	// SessionReportTTL is how long a session helper's report counts; the helper repeats it
	// every minute (sessionStatusEvery).
	SessionReportTTL = 5 * time.Minute
)

var statusRe = regexp.MustCompile(`^(on|(unsupported|error)_[a-z0-9_]{1,48})$`)

// ValidStatus is true for "on", "unsupported_<reason>" and "error_<reason>" (lowercase, digits,
// underscores; at most 48 characters of reason).
func ValidStatus(s string) bool { return statusRe.MatchString(s) }

type sessionReport struct {
	status string
	at     time.Time
}

var board struct {
	sync.Mutex
	local   map[string]string
	session map[uint32]sessionReport // clipboard reports by the sender's kernel uid
}

// SetStatus records the status of a channel the service runs itself (removable, print).
func SetStatus(channel, status string) {
	if !ValidStatus(status) {
		status = "error_bad_status"
	}
	board.Lock()
	defer board.Unlock()
	if board.local == nil {
		board.local = map[string]string{}
	}
	board.local[channel] = status
}

// Status is the last status a service channel recorded ("" when it has not run).
func Status(channel string) string {
	board.Lock()
	defer board.Unlock()
	return board.local[channel]
}

// ReportSessionStatus records what a session helper says of a channel only the session can
// watch (the clipboard). uid is the sender's uid as the kernel gave it (SO_PEERCRED), never a
// field of the message.
func ReportSessionStatus(uid uint32, channel, status string, at time.Time) error {
	if channel != ChannelClipboard {
		return fmt.Errorf("channel %q is not reported by the session", channel)
	}
	if !ValidStatus(status) {
		return fmt.Errorf("status %q is not on, unsupported_<reason> or error_<reason>", status)
	}
	board.Lock()
	defer board.Unlock()
	if board.session == nil {
		board.session = map[uint32]sessionReport{}
	}
	board.session[uid] = sessionReport{status: status, at: at}
	return nil
}

// ResetStatus forgets every status (tests; a fresh service starts empty).
func ResetStatus() {
	board.Lock()
	defer board.Unlock()
	board.local = nil
	board.session = nil
}

func clipboardStatus(now time.Time) string {
	board.Lock()
	defer board.Unlock()
	var newest sessionReport
	for _, r := range board.session {
		if now.Sub(r.at) > SessionReportTTL || r.at.After(now.Add(time.Minute)) {
			continue
		}
		if r.status == StatusOn {
			return StatusOn
		}
		if newest.at.IsZero() || r.at.After(newest.at) {
			newest = r
		}
	}
	if newest.status == "" {
		return statusNoSession
	}
	return newest.status
}

// Codes are the "<channel>:<status>" codes for the heartbeat's refused list: one per channel
// that DLP visibility asks for (and the admin did not turn off) and that is not on.
func Codes(p domain.DLPPolicy, now time.Time) []string {
	if !p.Visibility {
		return nil
	}
	var out []string
	add := func(channel, status string) {
		if status == "" {
			status = statusNotStarted
		}
		if status != StatusOn {
			out = append(out, channel+":"+status)
		}
	}
	if ChannelEnabled(p, domain.DestUSB) || ChannelEnabled(p, domain.DestBurn) {
		add(ChannelRemovable, Status(ChannelRemovable))
	}
	if ChannelEnabled(p, domain.DestPrint) {
		add(ChannelPrint, Status(ChannelPrint))
	}
	if ChannelEnabled(p, domain.DestClipboard) {
		add(ChannelClipboard, clipboardStatus(now))
	}
	sort.Strings(out)
	return out
}
