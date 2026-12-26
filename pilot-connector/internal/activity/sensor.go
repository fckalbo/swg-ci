package activity

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// Raw is one event as a source sees it, before the gate.
type Raw struct {
	Kind        string
	At          time.Time
	SessionID   int
	UserSID     string
	UserAccount string
	Program     *domain.ActivityProgram
	File        *domain.ActivityFile
}

// Source is a producer of events (ETW program starts AS-5, file events AS-6). The sensor starts it
// only while some enabled session is waiting for or has acknowledged the notice, and stops it
// otherwise. Start is called only from this file (a test holds it).
type Source interface {
	Start(sink func(Raw)) error
	Stop() error
	Running() bool
}

// Sessions lists the PC's interactive sessions. Without one the sensor sees nobody.
type Sessions interface {
	Interactive() []domain.SessionUser
}

// Config wires the sensor to the PC.
type Config struct {
	Dir      string                 // the service's state folder
	Key      func() ([]byte, error) // the device spool key (dlp.DeviceSpoolKey); read only to write or read rows
	Now      func() time.Time
	Sources  []Source
	Sessions Sessions
	// Trays says whether a session's tray is running (the pipe connection, AS-7). Nil: no tray
	// anywhere, so nothing is collected (CTO ruling AS-4 6.5).
	Trays    Trays
	NewID    func() string
	BootID   string
	SpoolCap int64         // default DefaultSpoolCap
	Expiry   time.Duration // default DefaultAuthExpiry
}

// Trays reports whether the tray runs in a session. Recording happens only while it does. Alive is
// called with the sensor's lock held: it must not call back into the Sensor.
type Trays interface {
	Alive(sessionID int) bool
}

// DefaultAuthExpiry: how long the last authenticated block holds without a new authenticated answer.
// After it the sensor records nothing new and keeps its spool (CTO ruling AS-4 6.3). 24 hours: an
// online PC gets an authenticated answer every tick, and the box's off reaches it in 2 minutes;
// the PCs that go a day without one are offline or cut off from the appliance, and a day bounds
// how long such a PC goes on recording after the box may have been turned off, while a PC that is
// only away overnight records again at its first authenticated answer.
const DefaultAuthExpiry = 24 * time.Hour

// Per-person states in the heartbeat's session_users (contract v1).
const (
	UserNotListed     = "not_listed"
	UserNoticePending = "notice_pending"
	UserCollecting    = "collecting"
	UserTrayClosed    = "tray_closed"
)

// purgeEvery: how often the PC deletes spool rows past the retention in states with no flush.
const purgeEvery = time.Hour

const (
	preNoticeWindow = 2 * time.Minute // founder D15: kept in memory at most 2 minutes before the ack
	preNoticeMax    = 500
)

type session struct {
	user    domain.SessionUser
	acked   int // notice version acknowledged in this session, 0 for none
	pending []Raw
}

// Sensor is the agent side of the endpoint activity sensor.
type Sensor struct {
	cfg Config

	mu       sync.Mutex
	policy   Policy
	state    string
	sessions map[int]*session
	// started: the sensor started cfg.Sources[i] and has not stopped it, so a source that is not
	// running then was stopped outside the agent. failing: its last Start failed (logged once).
	started  []bool
	failing  []bool
	counters domain.ActivitySensor
	collapse *collapser
	seq      int64
	retryAt  time.Time
	lastPost time.Time
	flushMu  sync.Mutex

	// startFailures counts the Start calls that failed. A start failure is not a restart: it is
	// tried again each tick and logged once until a Start succeeds.
	startFailures int64

	lastAuth  time.Time // the last authenticated answer
	expired   bool      // the last authenticated block is older than cfg.Expiry
	lastPurge time.Time
}

// New builds a sensor. It touches nothing on disk until rows are kept.
func New(cfg Config) *Sensor {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.NewID == nil {
		cfg.NewID = newUUID
	}
	if cfg.BootID == "" {
		cfg.BootID = newUUID()
	}
	if cfg.SpoolCap <= 0 {
		cfg.SpoolCap = DefaultSpoolCap
	}
	if cfg.Expiry <= 0 {
		cfg.Expiry = DefaultAuthExpiry
	}
	s := &Sensor{cfg: cfg, state: domain.ActivityOff, sessions: map[int]*session{},
		started: make([]bool, len(cfg.Sources)), failing: make([]bool, len(cfg.Sources))}
	s.collapse = newCollapser(s)
	return s
}

// Apply reads this tick's activity block and moves the sensor to match. Only an authenticated
// answer (over the pinned HTTPS or recorded-CA channel) is acted on. Any other tick keeps the last
// authenticated block until it is DefaultAuthExpiry old; then the sensor records nothing new and
// keeps its spool. An authenticated off deletes the spool (D16); an authenticated on flushes it.
func (s *Sensor) Apply(ctx context.Context, raw json.RawMessage, authenticated bool) domain.ActivityReport {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.cfg.Now()
	if authenticated {
		s.policy = ParsePolicy(raw)
		s.lastAuth, s.expired = now, false
		if !s.policy.On {
			s.offLocked()
			return s.reportLocked(nil)
		}
	} else if s.policy.On && !s.expired && now.Sub(s.lastAuth) >= s.cfg.Expiry {
		s.expireLocked(now)
	}
	if !s.policy.On || s.expired {
		s.purgeLocked(now)
		return s.reportLocked(nil)
	}
	p := s.policy

	var users []domain.SessionUser
	seen := map[int]bool{}
	for _, u := range s.interactive() {
		seen[u.SessionID] = true
		if !p.Enabled(u.SID) {
			delete(s.sessions, u.SessionID)
			u.State = UserNotListed
			users = append(users, u)
			continue
		}
		cur := s.sessions[u.SessionID]
		if cur == nil || !strings.EqualFold(cur.user.SID, u.SID) {
			cur = &session{user: u}
			s.sessions[u.SessionID] = cur
		}
		if cur.acked != 0 && cur.acked != p.Notice.Version {
			cur.acked = 0 // a new notice (group, retention or contact changed): shown again
		}
		cur.trim(now)
		switch {
		case !s.trayAlive(u.SessionID):
			cur.pending = nil // the notice cannot be shown: nothing waits for it
			u.State = UserTrayClosed
		case cur.acked == p.Notice.Version:
			u.State = UserCollecting
		default:
			u.State = UserNoticePending
		}
		users = append(users, u)
	}
	for id := range s.sessions {
		if !seen[id] {
			delete(s.sessions, id)
		}
	}

	pending, collecting := false, false
	for _, u := range users {
		collecting = collecting || u.State == UserCollecting
		pending = pending || u.State == UserNoticePending
	}
	switch {
	case collecting:
		s.state = domain.ActivityCollecting
	case pending:
		s.state = domain.ActivityNoticePending
	default:
		s.state = domain.ActivityArmed
	}
	s.runSourcesLocked(collecting || pending)
	s.collapse.closeExpired(now)
	s.purgeLocked(now)
	return s.reportLocked(users)
}

func (s *Sensor) trayAlive(sessionID int) bool {
	return s.cfg.Trays != nil && s.cfg.Trays.Alive(sessionID)
}

// expireLocked: the last authenticated block is too old. Stop the sources, keep what was already
// collected (open rows go to the spool), drop what waits for a notice, record nothing new.
func (s *Sensor) expireLocked(now time.Time) {
	s.runSourcesLocked(false)
	s.collapse.closeAll(now)
	for _, cur := range s.sessions {
		cur.pending = nil
	}
	s.expired = true
	s.state = domain.ActivityExpired
	log.Printf("swg-agent activity: no authenticated answer for %s; recording stopped, unsent rows kept", s.cfg.Expiry)
}

// purgeLocked deletes spool rows older than the retention (the last authenticated one, else the
// 90-day maximum), at most once an hour. Without a spool it reads nothing.
func (s *Sensor) purgeLocked(now time.Time) {
	if !s.lastPurge.IsZero() && now.Sub(s.lastPurge) < purgeEvery {
		return
	}
	s.lastPurge = now
	if _, err := os.Stat(s.path(SpoolFile)); err != nil {
		return
	}
	frames, err := s.loadLocked()
	if err != nil {
		log.Printf("swg-agent activity: purge: %v", err)
		return
	}
	aged := map[string]bool{}
	for _, f := range frames {
		if s.tooOld(f.ev.OccurredAt, now) {
			aged[f.ev.EventID] = true
		}
	}
	if len(aged) == 0 {
		return
	}
	if err := s.commitLocked(aged); err != nil {
		log.Printf("swg-agent activity: purge: %v", err)
		return
	}
	s.counters.DroppedAge += int64(len(aged))
}

func (s *Sensor) interactive() []domain.SessionUser {
	if s.cfg.Sessions == nil {
		return nil
	}
	var out []domain.SessionUser
	for _, u := range s.cfg.Sessions.Interactive() {
		if u.SessionID <= 0 || serviceSID(u.SID) {
			continue
		}
		out = append(out, u)
	}
	return out
}

func (s *Sensor) reportLocked(users []domain.SessionUser) domain.ActivityReport {
	rep := domain.ActivityReport{State: s.state}
	if s.policy.On && !s.expired {
		rep.SessionUsers = users
	}
	c := s.counters
	if s.state != domain.ActivityOff || c != (domain.ActivitySensor{}) {
		rep.Sensor = &c
	}
	return rep
}

// runSourcesLocked starts or stops the sources; a source someone else stopped is started again and
// counted (AG-T11). A source whose Start fails is a start failure, not a restart: it is tried again
// each tick and logged once until a Start succeeds.
func (s *Sensor) runSourcesLocked(want bool) {
	for i, src := range s.cfg.Sources {
		switch {
		case want && !src.Running():
			if s.started[i] {
				s.counters.SourceRestarts++
				log.Printf("swg-agent activity: a source was stopped outside the agent; starting it again")
			}
			s.started[i] = false
			if err := src.Start(s.Ingest); err != nil {
				s.startFailures++
				if !s.failing[i] {
					s.failing[i] = true
					log.Printf("swg-agent activity: start source: %v (tried again each tick, not logged again)", err)
				}
				continue
			}
			s.started[i], s.failing[i] = true, false
		case !want && src.Running():
			if err := src.Stop(); err != nil {
				log.Printf("swg-agent activity: stop source: %v", err)
			}
		}
		if !want {
			s.started[i], s.failing[i] = false, false
		}
	}
}

// offLocked: stop the sources, forget every session and ack, drop what is in memory, and delete
// the unsent spool and its quarantine (founder D16), counting what was deleted.
func (s *Sensor) offLocked() {
	s.runSourcesLocked(false)
	n := int64(s.collapse.discard())
	for _, cur := range s.sessions {
		cur.pending = nil
	}
	s.sessions = map[int]*session{}
	n += int64(s.deleteSpoolLocked())
	s.counters.DeletedOnOff += n
	s.state = domain.ActivityOff
}

// Ingest takes one event from a source.
func (s *Sensor) Ingest(r Raw) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.policy.On || s.expired || r.SessionID <= 0 || serviceSID(r.UserSID) || !knownKinds[r.Kind] || !s.policy.kind(r.Kind) {
		return
	}
	if (r.Kind == KindProgramStart) != (r.Program != nil) || (r.Kind != KindProgramStart) != (r.File != nil) {
		return
	}
	cur := s.sessions[r.SessionID]
	if cur == nil || !strings.EqualFold(cur.user.SID, r.UserSID) || !s.trayAlive(r.SessionID) {
		return
	}
	if r.At.IsZero() {
		r.At = s.cfg.Now()
	}
	if r.UserAccount == "" {
		r.UserAccount = cur.user.Account
	}
	cut(&r)
	if cur.acked != s.policy.Notice.Version {
		cur.pending = append(cur.pending, r)
		cur.trim(s.cfg.Now())
		return
	}
	s.collapse.add(r)
}

// AckNotice records that the tray showed notice version in session (founder D15). Taken only for
// an enabled session and the current notice. The events of the 2 minutes before are kept.
func (s *Sensor) AckNotice(sessionID, version int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.sessions[sessionID]
	if !s.policy.On || s.expired || cur == nil || version != s.policy.Notice.Version || !s.trayAlive(sessionID) {
		return false
	}
	cur.acked = version
	cur.trim(s.cfg.Now())
	for _, r := range cur.pending {
		s.collapse.add(r)
	}
	cur.pending = nil
	if s.state != domain.ActivityCollecting {
		s.state = domain.ActivityCollecting
	}
	return true
}

// PendingNotice returns the notice a session must see, if it has not acknowledged it.
func (s *Sensor) PendingNotice(sessionID int) (Notice, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cur := s.sessions[sessionID]
	if !s.policy.On || s.expired || cur == nil || cur.acked == s.policy.Notice.Version {
		return Notice{}, false
	}
	return s.policy.Notice, true
}

// NoteLost counts events the source says it lost (ETW buffers).
func (s *Sensor) NoteLost(n int64) {
	s.mu.Lock()
	s.counters.EtwLost += n
	s.mu.Unlock()
}

// Counters returns the counters since the service started.
func (s *Sensor) Counters() domain.ActivitySensor {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counters
}

func (s *Sensor) buffered(sessionID int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur := s.sessions[sessionID]; cur != nil {
		cur.trim(s.cfg.Now())
		return len(cur.pending)
	}
	return 0
}

// trim drops pre-notice events older than 2 minutes, and the oldest above 500.
func (c *session) trim(now time.Time) {
	i := 0
	for i < len(c.pending) && now.Sub(c.pending[i].At) > preNoticeWindow {
		i++
	}
	c.pending = c.pending[i:]
	if len(c.pending) > preNoticeMax {
		c.pending = c.pending[len(c.pending)-preNoticeMax:]
	}
	if len(c.pending) == 0 {
		c.pending = nil
	}
}

// cut clips the fields to the contract's limits on a UTF-8 character boundary (clipUTF8), so a
// multi-byte name is never split.
func cut(r *Raw) {
	clip := clipUTF8
	if r.Program != nil {
		p := *r.Program
		p.Name, p.Path = clip(p.Name, MaxName), clip(p.Path, MaxPath)
		p.Publisher, p.OriginalName = clip(p.Publisher, MaxName), clip(p.OriginalName, MaxName)
		r.Program = &p
	}
	if r.File != nil {
		f := *r.File
		f.Name, f.Path, f.DestLabel = clip(f.Name, MaxName), clip(f.Path, MaxPath), clip(f.DestLabel, MaxName)
		r.File = &f
	}
	r.UserAccount = clip(r.UserAccount, MaxName)
}

func newUUID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
