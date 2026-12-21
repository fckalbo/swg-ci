//go:build linux

package linuxagent

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sort"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ca"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/rbiopen"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/osuser"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/session"
)

// W7-LINUX L4, the service side of the session helper (amastan-agent session):
//
//   - session.hello: which helper is alive for which user, and what its session cannot show
//     (session:unsupported_<reason>, reported in the ack/heartbeat refused list);
//   - trust.nss.get / trust.nss.report: the trust area's per-user NSS order and its report, filed
//     under the kernel's uid of the sender (ca.RecordNSSReport), never one from the body;
//   - rbi.open / rbi.open.result: a safe-browsing open is handed to the helper of the person at
//     the screen; it counts as opened only when that helper says xdg-open worked.
//
// Service-side codes (besides the helpers' own):
//
//	session:unsupported_no_helper             a local desktop user has no session helper running
//	session:unsupported_logind_unavailable    the signed-in users cannot be listed
//	session:unsupported_no_graphical_session  an RBI open is asked and nobody is signed in locally

const (
	codeNoHelper     = ipc.SessionCodePrefix + "no_helper"
	codeNoLogind     = ipc.SessionCodePrefix + "logind_unavailable"
	codeNoGraphical  = ipc.SessionCodePrefix + "no_graphical_session"
	helperAliveFor   = 2*time.Minute + 15*time.Second // the helper says hello every 45 s
	defaultRBIWait   = 20 * time.Second
	maxHelloCodes    = 16
	sessionLogPrefix = "swg-agent session"
)

type helperSeen struct {
	at    time.Time
	hello ipc.SessionHello
}

type rbiWaiter struct {
	uid uint32
	ch  chan ipc.RBIOpenResult
}

type sessionHub struct {
	mu      sync.Mutex
	srv     *ipc.Server
	helpers map[uint32]helperSeen
	waiters map[string]rbiWaiter

	now       func() time.Time
	localUIDs func() (map[uint32]bool, error)
	activeUID func() (uint32, bool, error)
	nssOrder  func() (ca.NSSOrder, error)
	recordNSS func(uid uint32, rep ca.NSSReport) error
	rbiWait   time.Duration
}

func newSessionHub() *sessionHub {
	return &sessionHub{
		helpers:   map[uint32]helperSeen{},
		waiters:   map[string]rbiWaiter{},
		now:       time.Now,
		localUIDs: func() (map[uint32]bool, error) { return osuser.LocalSessionUIDs() },
		activeUID: func() (uint32, bool, error) { return osuser.ActiveSessionUID() },
		nssOrder:  ca.CurrentNSSOrder,
		recordNSS: ca.RecordNSSReport,
		rbiWait:   defaultRBIWait,
	}
}

// sessions is the running service's hub (cmdRun attaches it to the socket).
var sessions = newSessionHub()

// register adds the helper's types to the socket's allowed list. Before app.New (NewServer copies
// the registry).
func (h *sessionHub) register() {
	ipc.RegisterPeerHandler(ipc.TypeSessionHello, h.onHello)
	ipc.RegisterPeerHandler(ipc.TypeTrustNSSGet, h.onNSSGet)
	ipc.RegisterPeerHandler(ipc.TypeTrustNSSReport, h.onNSSReport)
	ipc.RegisterPeerHandler(ipc.TypeRBIOpenResult, h.onRBIResult)
}

// attach: the hub can now send to helpers; safe-browsing opens go through it.
func (h *sessionHub) attach(srv *ipc.Server) {
	h.mu.Lock()
	h.srv = srv
	h.mu.Unlock()
	rbiopen.Opener = h.openRBI
}

func okReply() *ipc.Message { return &ipc.Message{Type: ipc.TypeStatus, Body: []byte(`{"ok":true}`)} }

var errRootHelper = errors.New("the session helper never runs as root")

func (h *sessionHub) touch(uid uint32, hello *ipc.SessionHello) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.helpers[uid]
	s.at = h.now()
	if hello != nil {
		s.hello = *hello
	}
	h.helpers[uid] = s
}

// allowedHelperCodes: the helper runs as the user, so only the codes it may report pass.
var allowedHelperCodes = func() map[string]bool {
	m := map[string]bool{}
	for _, c := range session.HelperCodes {
		m[c] = true
	}
	return m
}()

func (h *sessionHub) onHello(peer ipc.Peer, msg ipc.Message) (*ipc.Message, error) {
	if peer.UID == 0 {
		return nil, errRootHelper
	}
	var hello ipc.SessionHello
	if err := json.Unmarshal(msg.Body, &hello); err != nil {
		return nil, fmt.Errorf("session.hello: %w", err)
	}
	var codes []string
	for _, c := range hello.Codes {
		if allowedHelperCodes[c] && len(codes) < maxHelloCodes {
			codes = append(codes, c)
		}
	}
	hello.Codes = codes
	h.mu.Lock()
	first := h.helpers[peer.UID].at.IsZero()
	h.mu.Unlock()
	h.touch(peer.UID, &hello)
	if first {
		log.Printf("%s helper uid=%d pid=%d status=%s session=%q codes=%v", sessionLogPrefix, peer.UID, peer.PID, hello.Status, hello.SessionType, codes)
	}
	return okReply(), nil
}

func (h *sessionHub) onNSSGet(peer ipc.Peer, _ ipc.Message) (*ipc.Message, error) {
	if peer.UID == 0 {
		return nil, errRootHelper
	}
	order, err := h.nssOrder()
	if err != nil {
		return nil, fmt.Errorf("NSS order: %w", err)
	}
	body, err := json.Marshal(order)
	if err != nil {
		return nil, err
	}
	return &ipc.Message{Type: ipc.TypeTrustNSSOrder, Body: body}, nil
}

func (h *sessionHub) onNSSReport(peer ipc.Peer, msg ipc.Message) (*ipc.Message, error) {
	if peer.UID == 0 {
		return nil, errRootHelper
	}
	var rep ca.NSSReport
	if err := json.Unmarshal(msg.Body, &rep); err != nil {
		return nil, fmt.Errorf("trust.nss.report: %w", err)
	}
	// The uid is the kernel's answer for this connection (SO_PEERCRED), never one from the body.
	if err := h.recordNSS(peer.UID, rep); err != nil {
		return nil, err
	}
	return okReply(), nil
}

func (h *sessionHub) onRBIResult(peer ipc.Peer, msg ipc.Message) (*ipc.Message, error) {
	var res ipc.RBIOpenResult
	if err := json.Unmarshal(msg.Body, &res); err != nil {
		return nil, fmt.Errorf("rbi.open.result: %w", err)
	}
	h.mu.Lock()
	w, ok := h.waiters[res.ID]
	h.mu.Unlock()
	if !ok {
		return nil, errors.New("rbi.open.result: no open is waiting under that id")
	}
	if w.uid != peer.UID {
		return nil, fmt.Errorf("rbi.open.result: uid %d answered an open sent to uid %d: refused", peer.UID, w.uid)
	}
	select {
	case w.ch <- res:
	default:
	}
	return okReply(), nil
}

func (h *sessionHub) alive(uid uint32) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.helpers[uid]
	return ok && h.now().Sub(s.at) <= helperAliveFor
}

func newOpenID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// openRBI is rbiopen.Opener: the person at the screen's helper opens the URL with xdg-open, as
// that person. An error (no user, no helper, no answer, xdg-open failed) leaves the launch to be
// tried again by the reconciler.
func (h *sessionHub) openRBI(url string) error {
	uid, ok, err := h.activeUID()
	if err != nil {
		return fmt.Errorf("rbiopen: the signed-in user is unknown: %w", err)
	}
	if !ok {
		return errors.New("rbiopen: nobody is signed in at this PC's screen")
	}
	if !h.alive(uid) {
		return fmt.Errorf("rbiopen: the session helper of uid %d is not running", uid)
	}
	h.mu.Lock()
	srv := h.srv
	h.mu.Unlock()
	if srv == nil {
		return errors.New("rbiopen: the agent socket is not running")
	}
	id := newOpenID()
	w := rbiWaiter{uid: uid, ch: make(chan ipc.RBIOpenResult, 1)}
	h.mu.Lock()
	h.waiters[id] = w
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		delete(h.waiters, id)
		h.mu.Unlock()
	}()
	body, _ := json.Marshal(ipc.RBIOpen{ID: id, URL: url})
	if srv.SendToUID(uid, ipc.Message{Type: ipc.TypeRBIOpen, ID: id, Body: body}) == 0 {
		return fmt.Errorf("rbiopen: the session helper of uid %d is not connected", uid)
	}
	select {
	case res := <-w.ch:
		if !res.OK {
			return fmt.Errorf("rbiopen: the session helper of uid %d could not open it: %s", uid, res.Error)
		}
		return nil
	case <-time.After(h.rbiWait):
		return fmt.Errorf("rbiopen: no answer from the session helper of uid %d in %s", uid, h.rbiWait)
	}
}

// codes are the session area's honesty codes for this ack/heartbeat. Nothing before the service
// is attached (no socket, nothing to say).
func (h *sessionHub) codes(d domain.DesiredState) []string {
	h.mu.Lock()
	attached := h.srv != nil
	h.mu.Unlock()
	if !attached {
		return nil
	}
	set := map[string]bool{}
	uids, err := h.localUIDs()
	switch {
	case err != nil:
		set[codeNoLogind] = true
	case len(uids) == 0:
		if d.RBILaunch != nil && d.RBILaunch.URL != "" {
			set[codeNoGraphical] = true
		}
	}
	for uid := range uids {
		if !h.alive(uid) {
			set[codeNoHelper] = true
			continue
		}
		h.mu.Lock()
		for _, c := range h.helpers[uid].hello.Codes {
			set[c] = true
		}
		h.mu.Unlock()
	}
	out := make([]string, 0, len(set))
	for c := range set {
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}
