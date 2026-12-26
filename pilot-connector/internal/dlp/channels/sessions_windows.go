//go:build windows

package channels

import (
	"log"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// sessionsTTL: how long a WTS listing is reused. File events come in bursts; sign-ins do not.
const sessionsTTL = 5 * time.Second

func systemSessions() SessionLister {
	return &cachedSessions{l: &wtsSessions{accounts: map[string]string{}}, ttl: sessionsTTL, now: time.Now}
}

// wtsSessions lists the active and disconnected (switched-away) sessions that have a user signed
// in, with the user's SID, account and profile folder, read from the session's token. The
// service runs as LocalSystem, which may ask for a session's token (WTSQueryUserToken).
type wtsSessions struct {
	mu       sync.Mutex
	accounts map[string]string // SID → DOMAIN\name: LookupAccountSid can ask a domain controller
	warned   bool
}

func (w *wtsSessions) Sessions() []Session {
	var info *windows.WTS_SESSION_INFO
	var n uint32
	if err := windows.WTSEnumerateSessions(0, 0, 1, &info, &n); err != nil {
		w.warnOnce(err)
		return nil
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(info)))
	console := windows.WTSGetActiveConsoleSessionId()
	var out []Session
	for _, si := range unsafe.Slice(info, n) {
		if !listedSession(si.SessionID, si.State) {
			continue
		}
		s, ok := w.session(si.SessionID)
		if !ok {
			continue
		}
		s.Console = si.SessionID == console
		out = append(out, s)
	}
	return out
}

// session reads one session's user from its token. No token: nobody is signed in there.
func (w *wtsSessions) session(id uint32) (Session, bool) {
	var tok windows.Token
	if err := windows.WTSQueryUserToken(id, &tok); err != nil {
		return Session{}, false
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return Session{}, false
	}
	sid := tu.User.Sid.String()
	if !personSID(sid) {
		return Session{}, false
	}
	profile, _ := tok.GetUserProfileDirectory()
	return Session{ID: int(id), SID: sid, Account: w.account(tu.User.Sid, sid), Profile: profile}, true
}

func (w *wtsSessions) account(s *windows.SID, sid string) string {
	w.mu.Lock()
	name, ok := w.accounts[sid]
	w.mu.Unlock()
	if ok {
		return name
	}
	acct, dom, _, err := s.LookupAccount("")
	if err != nil {
		return "" // not cached: asked again next time
	}
	name = acct
	if dom != "" {
		name = dom + `\` + acct
	}
	w.mu.Lock()
	w.accounts[sid] = name
	w.mu.Unlock()
	return name
}

func (w *wtsSessions) warnOnce(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.warned {
		w.warned = true
		log.Printf("swg-agent dlp: cannot list the PC's sessions (%v); file events name nobody", err)
	}
}
