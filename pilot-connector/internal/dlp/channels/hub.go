package channels

import (
	"context"
	"strings"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/activity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// EventHandler receives channel events.
type EventHandler func(ev dlp.Event)

// FileWrite is one file a service watcher saw written, before anything reads it: the hub hashes
// and scans it only for a switch that asks (W7 AS-6).
type FileWrite struct {
	Path      string
	DestClass string
	DestLabel string
	Action    string
	// Owner is the signed-in user whose profile holds the folder (a sync folder). Nil for a folder
	// that is nobody's (a removable drive): the event then names the session rule's user (F-3).
	Owner *Session
}

// runner is a running watcher; it stops when its context ends.
type runner interface {
	Run(ctx context.Context)
}

// watcherKit makes the hub's watchers (the OS ones, or a test's fakes).
type watcherKit struct {
	removable func(onEvent func(dlp.Event), onFile func(FileWrite)) runner
	// removableWrites: the removable watcher hands file writes to onFile without reading them
	// (Windows). Elsewhere it builds scanned DLP events itself, so the sensor never uses it.
	removableWrites bool
	sync            func(roots []string, sessions SessionLister, onFile func(FileWrite)) runner
	share           func(onEvent func(dlp.Event)) runner
}

func systemKit() watcherKit {
	return watcherKit{
		removable: func(onEvent func(dlp.Event), onFile func(FileWrite)) runner {
			w := NewRemovableWatcher(onEvent)
			attachFileHook(w, onFile)
			return w
		},
		removableWrites: removableReportsWrites,
		sync: func(roots []string, sessions SessionLister, onFile func(FileWrite)) runner {
			return NewSyncWatcher(roots, sessions, onFile)
		},
		share: func(onEvent func(dlp.Event)) runner { return NewShareWatcher(onEvent) },
	}
}

// Watcher groups.
const (
	groupRemovable = "removable" // usb, burn
	groupSync      = "sync"      // sync_folder
	groupShare     = "share"     // network_share
)

// Hub runs the channel watchers owned by the service. The watcher rule (design §3.8, the A30
// family): a watcher runs only while a switch that needs it is on, DLP visibility for that channel
// or the activity sensor's file source, and DLP and the sensor share one watcher, so a write is
// never watched twice. Clipboard and print are not here: the tray runs them for DLP only.
type Hub struct {
	mu       sync.Mutex
	onEvent  EventHandler
	kit      watcherKit
	sessions SessionLister // nil: events keep the user their watcher named (no WTS off Windows)

	// scan builds the DLP event of a write: hash and content scan, naming user (the DLP path only).
	scan func(fw FileWrite, user string, sessionID int) dlp.Event
	// hashFile hashes a write for an activity row when DLP did not: never a content scan.
	hashFile func(path string, max int64) (sum string, size int64, status string)

	dlpOn  bool
	policy domain.DLPPolicy
	sink   func(activity.Raw) // the sensor's, while its file source runs
	run    map[string]*liveWatcher
	gen    uint64

	// wants is the sensor's Wants (W7 integration): asked before a row's file is read, so nothing
	// is hashed for a kind or a person the sensor would drop. Nil: the sensor's gate alone decides.
	wants func(kind string, sessionID int, userSID string) bool
}

type liveWatcher struct {
	gen    uint64
	key    string
	cancel context.CancelFunc
}

func NewHub(onEvent EventHandler) *Hub {
	return newHub(onEvent, systemKit(), SystemSessions())
}

func newHub(onEvent EventHandler, kit watcherKit, sessions SessionLister) *Hub {
	return &Hub{
		onEvent:  onEvent,
		kit:      kit,
		sessions: sessions,
		scan:     scanForDLP,
		hashFile: hashForActivity,
		run:      map[string]*liveWatcher{},
	}
}

// scanForDLP is the DLP path's event: hash and content scan, as before; it names the session's
// user, never the service's own (F-3).
func scanForDLP(fw FileWrite, user string, sessionID int) dlp.Event {
	return dlp.NewSessionFileEvent(fw.Path, fw.DestClass, fw.DestLabel, fw.Action, user, sessionID)
}

// Start turns DLP on with policy (off when visibility is off). It may be called every tick: the
// watchers follow a changed channel list or sync-root list.
func (h *Hub) Start(ctx context.Context, policy domain.DLPPolicy) error {
	_ = ctx // the watchers live until Stop (or the sensor's source stops), not for one tick
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dlpOn, h.policy = policy.Visibility, policy
	h.reconcileLocked()
	return nil
}

// Stop turns DLP off. The watchers the activity sensor still uses keep running. Safe when DLP is
// already off.
func (h *Hub) Stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.dlpOn = false
	h.reconcileLocked()
}

// Running reports whether DLP is on in the hub.
func (h *Hub) Running() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dlpOn
}

// setSink starts (sink set) or stops (nil) the sensor's use of the watchers. It never calls sink
// and never waits for a watcher: the sensor calls it with its own lock held, and a watcher may be
// waiting for that lock inside sink.
func (h *Hub) setSink(sink func(activity.Raw)) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sink = sink
	h.reconcileLocked()
}

// setWants sets the sensor's Wants for the rows of the file source.
func (h *Hub) setWants(wants func(kind string, sessionID int, userSID string) bool) {
	h.mu.Lock()
	h.wants = wants
	h.mu.Unlock()
}

// Sessions is the session list the hub names writes with: the one list the sensor reads too
// (W7 integration), nil off Windows.
func (h *Hub) Sessions() SessionLister { return h.sessions }

// dlpWantsLocked: DLP is on for a destination class.
func (h *Hub) dlpWantsLocked(destClass string) bool {
	return h.dlpOn && ChannelEnabled(h.policy, destClass)
}

// syncRootsLocked: DLP's list while DLP watches sync folders and names some, else the defaults.
func (h *Hub) syncRootsLocked() []string {
	if h.dlpWantsLocked(domain.DestSyncFolder) && len(h.policy.SyncRoots) > 0 {
		return h.policy.SyncRoots
	}
	return DefaultSyncRoots
}

// reconcileLocked starts the watchers a switch needs and stops the others. A cancelled watcher's
// late events are dropped (its generation is no longer current).
func (h *Hub) reconcileLocked() {
	// Without a session list (off Windows) no write could name a person, so the sensor's source
	// needs no watcher.
	sensor := h.sink != nil && h.sessions != nil
	want := map[string]string{}
	if h.dlpWantsLocked(domain.DestUSB) || h.dlpWantsLocked(domain.DestBurn) || (sensor && h.kit.removableWrites) {
		want[groupRemovable] = ""
	}
	roots := h.syncRootsLocked()
	if h.dlpWantsLocked(domain.DestSyncFolder) || sensor {
		want[groupSync] = strings.Join(roots, "\x00")
	}
	if h.dlpWantsLocked(domain.DestNetworkShare) {
		want[groupShare] = ""
	}
	for g, w := range h.run {
		if key, ok := want[g]; !ok || key != w.key {
			w.cancel()
			delete(h.run, g)
		}
	}
	for g, key := range want {
		if _, ok := h.run[g]; !ok {
			h.startLocked(g, key, roots)
		}
	}
}

func (h *Hub) startLocked(group, key string, roots []string) {
	h.gen++
	gen := h.gen
	onEvent := func(ev dlp.Event) { h.relay(group, gen, ev) }
	onFile := func(fw FileWrite) { h.file(group, gen, fw) }
	var r runner
	switch group {
	case groupRemovable:
		r = h.kit.removable(onEvent, onFile)
	case groupSync:
		r = h.kit.sync(append([]string(nil), roots...), h.sessions, onFile)
	case groupShare:
		r = h.kit.share(onEvent)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.run[group] = &liveWatcher{gen: gen, key: key, cancel: cancel}
	go r.Run(ctx)
}

// snapshot is what one event needs from the hub, read under its lock.
type snapshot struct {
	current  bool
	dlp      bool
	sink     func(activity.Raw)
	wants    func(kind string, sessionID int, userSID string) bool
	sessions SessionLister
}

func (h *Hub) snap(group string, gen uint64, destClass string) snapshot {
	h.mu.Lock()
	defer h.mu.Unlock()
	w := h.run[group]
	return snapshot{
		current:  w != nil && w.gen == gen,
		dlp:      h.dlpWantsLocked(destClass),
		sink:     h.sink,
		wants:    h.wants,
		sessions: h.sessions,
	}
}

// relay hands a watcher's own DLP event (mount, unmount, a share write, a Linux drive write) to
// DLP, naming the session's user on Windows (F-3: never the service's USERNAME).
func (h *Hub) relay(group string, gen uint64, ev dlp.Event) {
	s := h.snap(group, gen, ev.DestClass)
	if !s.current || !s.dlp || h.onEvent == nil {
		return
	}
	if s.sessions != nil {
		ev.LocalUser, ev.SessionID = "", 0
		if who, _, ok := attribute(s.sessions.Sessions()); ok {
			ev.LocalUser, ev.SessionID = who.Account, who.ID
		}
	}
	h.onEvent(ev)
}

// file takes one write. DLP on for its channel: the DLP event (hashed and scanned, as before) is
// the record, and the sensor gets no row for it (design §3.4: the timeline reads it from
// dlp_events; no double record). DLP off for its channel: an activity row when the sensor's
// source runs and the sensor wants this kind and person, and nothing reads the content.
func (h *Hub) file(group string, gen uint64, fw FileWrite) {
	s := h.snap(group, gen, fw.DestClass)
	kind := activityKind(fw.DestClass)
	if !s.current || (!s.dlp && (s.sink == nil || kind == "")) {
		return
	}
	who, conf, named := whoWrote(fw, s.sessions)
	if s.dlp {
		user, session := "", 0
		if named {
			user, session = who.Account, who.ID
		}
		ev := h.scan(fw, user, session)
		if h.onEvent != nil {
			h.onEvent(ev)
		}
		return
	}
	if named && (s.wants == nil || s.wants(kind, who.ID, who.SID)) {
		s.sink(h.activityRow(kind, fw, who, conf))
	}
}

// whoWrote: a sync folder's write names the profile's user (they are signed in: only their
// folders are watched); any other names the session rule's user (F-3).
func whoWrote(fw FileWrite, sessions SessionLister) (Session, string, bool) {
	if fw.Owner != nil {
		return *fw.Owner, ConfidenceSession, true
	}
	if sessions == nil {
		return Session{}, "", false
	}
	return attribute(sessions.Sessions())
}

// ChannelEnabled returns whether a dest_class should emit (default on when visibility).
func ChannelEnabled(policy domain.DLPPolicy, destClass string) bool {
	if !policy.Visibility {
		return false
	}
	if policy.Channels == nil {
		return true
	}
	mode, ok := policy.Channels[destClass]
	if !ok {
		return true
	}
	return mode != "off"
}
