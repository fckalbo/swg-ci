package channels

import (
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 AS-6 (F-3, F-4): the PC's signed-in sessions, for the channels the service runs. The service
// runs as LocalSystem in session 0: its own USERNAME and home folder are never the person's.

// user_confidence of a service-side file event (design §3.4): a directory watch cannot tell who
// wrote a file, so the event names the only interactive session's user, or with several the
// console session's user as a guess.
const (
	ConfidenceSession      = "session"
	ConfidenceConsoleGuess = "console_guess"
)

// Session is a signed-in interactive session.
type Session struct {
	ID      int
	SID     string
	Account string // DOMAIN\name
	Profile string // the user's profile folder
	Console bool   // the session attached to the PC's console
}

// SessionLister lists the PC's sessions. Callers keep only people's (see people).
type SessionLister interface {
	Sessions() []Session
}

// SystemSessions is the PC's session list: WTS on Windows (cached a few seconds), nil elsewhere
// (the Linux channels name the drive's or the socket peer's user themselves).
func SystemSessions() SessionLister { return systemSessions() }

// SensorSessions gives the activity sensor the same list (activity.Sessions), so a file row names
// a session the sensor's gate knows. It is the sensor's only session list (W7 integration: AS-6's
// list and AS-7's provider merged): active and disconnected sessions count as signed in, session 0
// and service accounts never count, one row per session (the first wins).
type SensorSessions struct{ Lister SessionLister }

func (s SensorSessions) Interactive() []domain.SessionUser {
	if s.Lister == nil {
		return nil
	}
	var out []domain.SessionUser
	seen := map[int]bool{}
	for _, p := range people(s.Lister.Sessions()) {
		if seen[p.ID] {
			continue
		}
		seen[p.ID] = true
		out = append(out, domain.SessionUser{SID: p.SID, Account: p.Account, SessionID: p.ID})
	}
	return out
}

// WTS session states (WTS_CONNECTSTATE_CLASS, wtsapi32.h). A Windows-only test checks them against
// golang.org/x/sys/windows.
const (
	wtsActive       uint32 = 0
	wtsConnected    uint32 = 1
	wtsConnectQuery uint32 = 2
	wtsShadow       uint32 = 3
	wtsDisconnected uint32 = 4
	wtsIdle         uint32 = 5
	wtsListen       uint32 = 6
	wtsReset        uint32 = 7
	wtsDown         uint32 = 8
	wtsInit         uint32 = 9
)

// signedInState: a user is logged on to a session in this state. Active, or disconnected (switched
// away, the user's programs still running). Every other state has nobody logged on.
func signedInState(state uint32) bool {
	return state == wtsActive || state == wtsDisconnected
}

// listedSession: the Windows reader reads a user only from such a WTS row: never session 0, and
// signed in only.
func listedSession(id, state uint32) bool {
	return id != 0 && signedInState(state)
}

// people keeps the sessions of people: never session 0, never a service, window-manager or
// driver account. Sorted by session id.
func people(list []Session) []Session {
	var out []Session
	for _, s := range list {
		if s.ID <= 0 || !personSID(s.SID) {
			continue
		}
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ID < out[j].ID }) // stable: the first row of a session wins
	return out
}

// personSID: a domain or local account (S-1-5-21-…) or an Entra ID account (S-1-12-1-…).
// LocalSystem, LocalService, NetworkService, NT SERVICE\*, DWM and UMFD accounts are not.
func personSID(sid string) bool {
	s := strings.ToUpper(strings.TrimSpace(sid))
	return strings.HasPrefix(s, "S-1-5-21-") || strings.HasPrefix(s, "S-1-12-1-")
}

// attribute names the person a service-side file event is about (F-3): with one interactive
// session, its user ("session"); with several, the console session's user ("console_guess").
// With nobody, or several and no person on the console, it names nobody: never the service's own
// account.
func attribute(list []Session) (Session, string, bool) {
	p := people(list)
	switch {
	case len(p) == 0:
		return Session{}, "", false
	case len(p) == 1:
		return p[0], ConfidenceSession, true
	}
	for _, s := range p {
		if s.Console {
			return s, ConfidenceConsoleGuess, true
		}
	}
	return Session{}, "", false
}

// cachedSessions keeps a list for ttl: a burst of file events (a sync client's first download)
// must not ask the system for its sessions once per file.
type cachedSessions struct {
	l   SessionLister
	ttl time.Duration
	now func() time.Time

	mu   sync.Mutex
	at   time.Time
	list []Session
}

func (c *cachedSessions) Sessions() []Session {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if c.at.IsZero() || now.Sub(c.at) >= c.ttl || now.Before(c.at) {
		c.list, c.at = c.l.Sessions(), now
	}
	return append([]Session(nil), c.list...)
}

// displayPath hides the profile folder in a path the sensor keeps (design §3.4: "%USERPROFILE%").
func displayPath(path, profile string) string {
	if profile == "" || len(path) <= len(profile) || !strings.EqualFold(path[:len(profile)], profile) {
		return path
	}
	if c := path[len(profile)]; c != '\\' && c != '/' {
		return path
	}
	return "%USERPROFILE%" + path[len(profile):]
}

// baseName is the last element of a Windows or a slash path.
func baseName(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '\\' || path[i] == '/' {
			return path[i+1:]
		}
	}
	return path
}
