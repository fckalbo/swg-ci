package channels

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/activity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 AS-6: the sensor's file source, the watcher rule (design §3.8), F-3 (who a service-side
// event names). Every SID, account, path and hash here is synthetic, made up for these tests.

const (
	tSIDOne   = "S-1-5-21-1000000001-1000000002-1000000003-1105"
	tSIDTwo   = "S-1-5-21-1000000001-1000000002-1000000003-1106"
	tAcctOne  = `EXAMPLE\user.one`
	tAcctTwo  = `EXAMPLE\user.two`
	tHash     = "0000000000000000000000000000000000000000000000000000000000000002"
	tUSBPath  = `E:\report.xlsx`
	tUSBLabel = "EXAMPLE USB"
)

var (
	oneSession   = []Session{{ID: 2, SID: tSIDOne, Account: tAcctOne, Console: true}}
	twoSessions  = []Session{{ID: 2, SID: tSIDOne, Account: tAcctOne}, {ID: 3, SID: tSIDTwo, Account: tAcctTwo, Console: true}}
	serviceOnly  = []Session{{ID: 0, SID: "S-1-5-18", Account: `NT AUTHORITY\SYSTEM`, Console: true}, {ID: 1, SID: "S-1-5-90-0-1", Account: `Window Manager\DWM-1`}}
	usbWrite     = FileWrite{Path: tUSBPath, DestClass: domain.DestUSB, DestLabel: tUSBLabel, Action: "write"}
	settleWindow = 2 * time.Second
)

type fakeSessionList struct {
	mu   sync.Mutex
	list []Session
}

func (f *fakeSessionList) Sessions() []Session {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]Session(nil), f.list...)
}

func (f *fakeSessionList) set(list []Session) {
	f.mu.Lock()
	f.list = list
	f.mu.Unlock()
}

// fakeRunner is one watcher the hub started. It runs until its context ends.
type fakeRunner struct {
	ctx     context.Context
	group   string
	roots   []string
	onEvent func(dlp.Event)
	onFile  func(FileWrite)
	exited  chan struct{}
	started chan struct{}
}

func (r *fakeRunner) Run(ctx context.Context) {
	r.ctx = ctx
	close(r.started)
	<-ctx.Done()
	close(r.exited)
}

// live: started, and the hub has not cancelled it.
func (r *fakeRunner) live(t *testing.T) bool {
	t.Helper()
	select {
	case <-r.started:
	case <-time.After(settleWindow):
		t.Fatalf("watcher %s never started", r.group)
	}
	return r.ctx.Err() == nil
}

func (r *fakeRunner) done() bool {
	select {
	case <-r.exited:
		return true
	default:
		return false
	}
}

// fakeKit replaces the OS watchers; it records every watcher the hub made.
type fakeKit struct {
	mu   sync.Mutex
	made []*fakeRunner
}

func (k *fakeKit) add(r *fakeRunner) runner {
	r.exited, r.started = make(chan struct{}), make(chan struct{})
	k.mu.Lock()
	k.made = append(k.made, r)
	k.mu.Unlock()
	return r
}

func (k *fakeKit) kit() watcherKit {
	return watcherKit{
		removable: func(onEvent func(dlp.Event), onFile func(FileWrite)) runner {
			return k.add(&fakeRunner{group: "removable", onEvent: onEvent, onFile: onFile})
		},
		removableWrites: true,
		sync: func(roots []string, _ SessionLister, onFile func(FileWrite)) runner {
			return k.add(&fakeRunner{group: "sync", roots: roots, onFile: onFile})
		},
		share: func(onEvent func(dlp.Event)) runner {
			return k.add(&fakeRunner{group: "share", onEvent: onEvent})
		},
	}
}

// made returns the watchers of a group the hub made, in order.
func (k *fakeKit) of(group string) []*fakeRunner {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []*fakeRunner
	for _, r := range k.made {
		if r.group == group {
			out = append(out, r)
		}
	}
	return out
}

// running: the groups of the watchers whose context is still live.
func (k *fakeKit) running(t *testing.T) []string {
	t.Helper()
	k.mu.Lock()
	made := append([]*fakeRunner(nil), k.made...)
	k.mu.Unlock()
	var live []string
	for _, r := range made {
		if r.live(t) {
			live = append(live, r.group)
		}
	}
	return live
}

// waitEnded fails unless r stops within the settle window.
func waitEnded(t *testing.T, r *fakeRunner) {
	t.Helper()
	select {
	case <-r.exited:
	case <-time.After(settleWindow):
		t.Fatalf("watcher %s still runs", r.group)
	}
}

type hubRig struct {
	t      *testing.T
	kit    *fakeKit
	sess   *fakeSessionList
	hub    *Hub
	src    *ActivitySource
	mu     sync.Mutex
	dlpEvs []dlp.Event
	rows   []activity.Raw
	scans  int
	hashes int
	// scanForbidden: the test fails if the DLP content scan runs.
	scanForbidden bool
}

func newHubRig(t *testing.T, sessions []Session) *hubRig {
	t.Helper()
	g := &hubRig{t: t, kit: &fakeKit{}, sess: &fakeSessionList{list: sessions}}
	g.hub = newHub(func(ev dlp.Event) {
		g.mu.Lock()
		g.dlpEvs = append(g.dlpEvs, ev)
		g.mu.Unlock()
	}, g.kit.kit(), g.sess)
	g.hub.scan = func(fw FileWrite, user string, sessionID int) dlp.Event {
		g.mu.Lock()
		g.scans++
		forbidden := g.scanForbidden
		g.mu.Unlock()
		if forbidden {
			t.Errorf("the DLP content scan ran for %s with DLP off", fw.Path)
		}
		return dlp.Event{Path: fw.Path, FileName: "report.xlsx", FileHash: tHash, FileSize: 40960,
			DestClass: fw.DestClass, DestLabel: fw.DestLabel, Action: fw.Action, LocalUser: user, SessionID: sessionID,
			ContentHit: "synthetic_hit", Label: "Restricted"}
	}
	g.hub.hashFile = func(path string, max int64) (string, int64, string) {
		g.mu.Lock()
		g.hashes++
		g.mu.Unlock()
		return tHash, 40960, "ok"
	}
	g.src = NewActivitySource(g.hub)
	t.Cleanup(func() {
		_ = g.src.Stop()
		g.hub.Stop()
	})
	return g
}

func (g *hubRig) sink(r activity.Raw) {
	g.mu.Lock()
	g.rows = append(g.rows, r)
	g.mu.Unlock()
}

func (g *hubRig) startSource() {
	g.t.Helper()
	if err := g.src.Start(g.sink); err != nil {
		g.t.Fatal(err)
	}
}

func (g *hubRig) dlpOn(p domain.DLPPolicy) {
	g.t.Helper()
	p.Visibility = true
	if err := g.hub.Start(context.Background(), p); err != nil {
		g.t.Fatal(err)
	}
}

func (g *hubRig) got() ([]dlp.Event, []activity.Raw, int, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]dlp.Event(nil), g.dlpEvs...), append([]activity.Raw(nil), g.rows...), g.scans, g.hashes
}

// only returns the one live watcher of a group.
func (g *hubRig) only(group string) *fakeRunner {
	g.t.Helper()
	var live []*fakeRunner
	for _, r := range g.kit.of(group) {
		if r.live(g.t) {
			live = append(live, r)
		}
	}
	if len(live) != 1 {
		g.t.Fatalf("%d %s watchers run, want 1", len(live), group)
	}
	return live[0]
}

func sortedJoin(s []string) string {
	c := append([]string(nil), s...)
	for i := range c {
		for j := i + 1; j < len(c); j++ {
			if c[j] < c[i] {
				c[i], c[j] = c[j], c[i]
			}
		}
	}
	return strings.Join(c, ",")
}

// --- The watcher rule (design §3.8) ---------------------------------------------------------------

// DLP off, the sensor's source started: the removable and sync watchers run for the sensor, a USB
// write reaches the sink as an activity row, and no content scan runs (HN-T06).
func TestActivityOnlyUSBWriteIsARowAndNoContentScanRuns(t *testing.T) {
	g := newHubRig(t, oneSession)
	g.scanForbidden = true
	g.startSource()
	if got := sortedJoin(g.kit.running(t)); got != "removable,sync" {
		t.Fatalf("watchers for the sensor alone: %q, want removable,sync (never share, clipboard or print)", got)
	}
	g.only("removable").onFile(usbWrite)

	evs, rows, scans, hashes := g.got()
	if len(evs) != 0 || scans != 0 {
		t.Fatalf("DLP off: %d DLP events, %d scans, want none", len(evs), scans)
	}
	if len(rows) != 1 || hashes != 1 {
		t.Fatalf("activity rows=%d hashes=%d, want 1 and 1", len(rows), hashes)
	}
	r := rows[0]
	want := domain.ActivityFile{Name: "report.xlsx", Path: tUSBPath, Size: 40960, SHA256: tHash, HashStatus: "ok",
		DestClass: domain.DestUSB, DestLabel: tUSBLabel, UserConfidence: ConfidenceSession}
	if r.Kind != activity.KindFileUSB || r.Program != nil || r.File == nil || *r.File != want {
		t.Fatalf("row %+v file %+v, want %s with %+v", r, r.File, activity.KindFileUSB, want)
	}
	if r.SessionID != 2 || r.UserSID != tSIDOne || r.UserAccount != tAcctOne {
		t.Fatalf("row names session %d %s %s, want 2 %s %s", r.SessionID, r.UserSID, r.UserAccount, tSIDOne, tAcctOne)
	}
}

// The activity path reads no content: with the real hashing (no fake), a synthetic file gives a
// row with its hash and size and nothing else, and the scanner is never called.
func TestActivityOnlyRowFromARealFileCarriesHashAndSizeOnly(t *testing.T) {
	g := newHubRig(t, oneSession)
	g.scanForbidden = true
	g.hub.hashFile = hashForActivity
	dir := t.TempDir()
	p := filepath.Join(dir, "notes.txt")
	body := "synthetic test content\n"
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	g.startSource()
	g.only("removable").onFile(FileWrite{Path: p, DestClass: domain.DestUSB, DestLabel: tUSBLabel, Action: "write"})
	_, rows, scans, _ := g.got()
	if scans != 0 || len(rows) != 1 {
		t.Fatalf("scans=%d rows=%d", scans, len(rows))
	}
	f := rows[0].File
	if f.HashStatus != "ok" || len(f.SHA256) != 64 || f.Size != int64(len(body)) || f.Name != "notes.txt" {
		t.Fatalf("file %+v", f)
	}
}

// A file over the removable hash cap is not read: too_large, size only.
func TestActivityHashCapsOnRemovableDrives(t *testing.T) {
	sum, size, status := hashForActivityCapped(t, 65<<20, 64<<20)
	if sum != "" || status != "too_large" || size != 65<<20 {
		t.Fatalf("over the cap: sum=%q size=%d status=%s", sum, size, status)
	}
	if _, _, status := hashForActivity(filepath.Join(t.TempDir(), "gone"), 64<<20); status != "unavailable" {
		t.Fatalf("a file pulled before hashing: %s, want unavailable", status)
	}
	if hashCap(domain.DestUSB) != 64<<20 || hashCap(domain.DestSyncFolder) != 256<<20 {
		t.Fatalf("caps usb=%d sync=%d (design §3.11: 64 MiB removable, 256 MiB otherwise)", hashCap(domain.DestUSB), hashCap(domain.DestSyncFolder))
	}
}

func hashForActivityCapped(t *testing.T, size, max int64) (string, int64, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "big.bin")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(size); err != nil { // sparse: no 65 MiB written
		t.Fatal(err)
	}
	f.Close()
	return hashForActivity(p, max)
}

// DLP on and the sensor on: one watcher per channel, and one write gives one DLP event (scanned,
// as before) and no activity row: with DLP on for a channel the DLP event is the record (design
// §3.4, reports/w7-endpoint-activity-plan.md:288; W7 lead ruling 1 on AS-6: no double record).
func TestBothOnShareOneWatcherAndAWriteIsTheDLPEventOnly(t *testing.T) {
	g := newHubRig(t, oneSession)
	g.dlpOn(domain.DLPPolicy{})
	g.startSource()
	if n := len(g.kit.of("removable")); n != 1 {
		t.Fatalf("%d removable watchers made, want 1 shared", n)
	}
	if n := len(g.kit.of("sync")); n != 1 {
		t.Fatalf("%d sync watchers made, want 1 shared", n)
	}
	if got := sortedJoin(g.kit.running(t)); got != "removable,share,sync" {
		t.Fatalf("running %q", got)
	}
	g.only("removable").onFile(usbWrite)
	evs, rows, scans, hashes := g.got()
	if len(evs) != 1 || scans != 1 {
		t.Fatalf("DLP events=%d scans=%d, want 1 and 1", len(evs), scans)
	}
	if evs[0].ContentHit != "synthetic_hit" || evs[0].LocalUser != tAcctOne || evs[0].SessionID != 2 {
		t.Fatalf("DLP event %+v", evs[0])
	}
	if len(rows) != 0 || hashes != 0 {
		t.Fatalf("activity rows=%d own hashes=%d, want 0 and 0 (the DLP event is the record)", len(rows), hashes)
	}
}

// DLP on for USB and off for sync folders: a USB write is a DLP event only, a sync write an
// activity row only (hashed, never scanned). One watcher each.
func TestDLPOnForUSBOffForSyncEachWriteHasOneRecord(t *testing.T) {
	one, two, _ := profiles(t)
	g := newHubRig(t, signedIn(one, two))
	g.dlpOn(domain.DLPPolicy{Channels: map[string]string{"sync_folder": "off"}})
	g.startSource()
	g.only("removable").onFile(usbWrite)
	evs, rows, scans, hashes := g.got()
	if len(evs) != 1 || scans != 1 || len(rows) != 0 || hashes != 0 {
		t.Fatalf("USB write: dlp=%d scans=%d rows=%d hashes=%d, want 1 1 0 0", len(evs), scans, len(rows), hashes)
	}
	owner := signedIn(one, two)[0]
	g.only("sync").onFile(FileWrite{Path: filepath.Join(one, "OneDrive", "plan.docx"), DestClass: domain.DestSyncFolder, DestLabel: "OneDrive", Action: "write", Owner: &owner})
	evs, rows, scans, hashes = g.got()
	if len(evs) != 1 || scans != 1 {
		t.Fatalf("sync write with DLP off for sync: dlp=%d scans=%d, want still 1 and 1", len(evs), scans)
	}
	if len(rows) != 1 || hashes != 1 || rows[0].Kind != activity.KindFileSync || rows[0].UserSID != tSIDOne {
		t.Fatalf("sync write: rows %+v hashes=%d, want one file_sync_write row", rows, hashes)
	}
	if n, m := len(g.kit.of("removable")), len(g.kit.of("sync")); n != 1 || m != 1 {
		t.Fatalf("watchers made removable=%d sync=%d, want 1 and 1", n, m)
	}
}

// Both off: no watcher at all.
func TestBothOffNoWatcherRuns(t *testing.T) {
	g := newHubRig(t, oneSession)
	if err := g.hub.Start(context.Background(), domain.DLPPolicy{Visibility: false}); err != nil {
		t.Fatal(err)
	}
	g.hub.Stop()
	if n := len(g.kit.made); n != 0 {
		t.Fatalf("%d watchers made with DLP and the sensor off", n)
	}
	// DLP on with every channel off: still none.
	g.dlpOn(domain.DLPPolicy{Channels: map[string]string{"usb": "off", "burn": "off", "sync_folder": "off", "network_share": "off"}})
	if n := len(g.kit.made); n != 0 {
		t.Fatalf("%d watchers made with every DLP channel off", n)
	}
}

// Without a session list (off Windows) no write could name a person: the sensor's source starts
// no watcher at all.
func TestNoSessionListTheSourceStartsNoWatcher(t *testing.T) {
	k := &fakeKit{}
	h := newHub(nil, k.kit(), nil)
	src := NewActivitySource(h)
	if err := src.Start(func(activity.Raw) { t.Error("a row without a session list") }); err != nil {
		t.Fatal(err)
	}
	defer src.Stop()
	if n := len(k.made); n != 0 {
		t.Fatalf("%d watchers made for the sensor without a session list", n)
	}
}

// DLP on for a channel and off for the rest: only that channel's watcher (A30 family).
func TestDLPRunsOnlyTheWatchersOfItsOnChannels(t *testing.T) {
	g := newHubRig(t, oneSession)
	g.dlpOn(domain.DLPPolicy{Channels: map[string]string{"usb": "off", "burn": "off", "network_share": "off"}})
	if got := sortedJoin(g.kit.running(t)); got != "sync" {
		t.Fatalf("running %q, want sync", got)
	}
}

// The source's Stop ends the watchers it alone needed; DLP's stay. Stop then Start again works.
func TestSourceStopEndsItsWatchersAndStartsAgain(t *testing.T) {
	g := newHubRig(t, oneSession)
	g.startSource()
	if !g.src.Running() {
		t.Fatal("source not running after Start")
	}
	rem, syn := g.only("removable"), g.only("sync")
	if err := g.src.Stop(); err != nil {
		t.Fatal(err)
	}
	if g.src.Running() {
		t.Fatal("source running after Stop")
	}
	waitEnded(t, rem)
	waitEnded(t, syn)
	// A write a stopped watcher still had in hand is dropped.
	rem.onFile(usbWrite)
	if _, rows, _, _ := g.got(); len(rows) != 0 {
		t.Fatalf("a stopped watcher's write reached the sensor: %+v", rows)
	}
	if err := g.src.Stop(); err != nil { // safe when already stopped
		t.Fatal(err)
	}

	g.startSource()
	g.only("removable").onFile(usbWrite)
	if _, rows, _, _ := g.got(); len(rows) != 1 {
		t.Fatalf("after Start again: %d rows, want 1", len(rows))
	}

	// With DLP on, stopping the source keeps DLP's watcher (the same one, not a new one).
	g.dlpOn(domain.DLPPolicy{})
	shared := g.only("removable")
	if err := g.src.Stop(); err != nil {
		t.Fatal(err)
	}
	if !shared.live(t) || g.only("removable") != shared {
		t.Fatal("stopping the sensor's source stopped or replaced DLP's removable watcher")
	}
	// And DLP's stop with the sensor off ends it.
	g.hub.Stop()
	waitEnded(t, shared)
}

// DLP's stop keeps the watchers the sensor still needs.
func TestDLPStopKeepsTheSensorsWatchers(t *testing.T) {
	g := newHubRig(t, oneSession)
	g.dlpOn(domain.DLPPolicy{})
	g.startSource()
	share := g.only("share")
	rem := g.only("removable")
	g.hub.Stop()
	waitEnded(t, share)
	if !rem.live(t) || g.only("removable") != rem {
		t.Fatal("DLP off stopped the removable watcher the sensor still uses")
	}
	g.only("removable").onFile(usbWrite)
	evs, rows, scans, _ := g.got()
	if len(evs) != 0 || scans != 0 || len(rows) != 1 {
		t.Fatalf("after DLP off: dlp=%d scans=%d rows=%d, want 0 0 1", len(evs), scans, len(rows))
	}
}

// Mount and unmount, burn (CD) writes and share writes are DLP's only: never activity rows.
func TestOnlyUSBAndSyncWritesBecomeRows(t *testing.T) {
	g := newHubRig(t, oneSession)
	g.dlpOn(domain.DLPPolicy{})
	g.startSource()
	rem := g.only("removable")
	rem.onEvent(dlp.Event{Path: `E:\`, DestClass: domain.DestUSB, Action: "mount", LocalUser: "SERVICE-HOST$"})
	rem.onFile(FileWrite{Path: `F:\disc.iso`, DestClass: domain.DestBurn, DestLabel: "DVD", Action: "write"})
	g.only("share").onEvent(dlp.Event{Path: `Z:\x.txt`, DestClass: domain.DestNetworkShare, Action: "write", LocalUser: "SERVICE-HOST$"})
	evs, rows, _, _ := g.got()
	if len(rows) != 0 {
		t.Fatalf("rows %+v, want none", rows)
	}
	if len(evs) != 3 {
		t.Fatalf("%d DLP events, want 3", len(evs))
	}
}

// --- F-3: who a service-side event names ----------------------------------------------------------

// One interactive session: its user, user_confidence=session. Never the service's USERNAME.
func TestServiceSideEventNamesTheSessionUserNotUSERNAME(t *testing.T) {
	t.Setenv("USERNAME", "SERVICE-HOST$")
	g := newHubRig(t, oneSession)
	g.dlpOn(domain.DLPPolicy{})
	g.startSource()
	rem := g.only("removable")
	rem.onFile(usbWrite)
	rem.onEvent(dlp.Event{Path: `E:\`, DestClass: domain.DestUSB, Action: "mount", LocalUser: "SERVICE-HOST$"})
	evs, rows, _, _ := g.got()
	if len(evs) != 2 {
		t.Fatalf("%d DLP events, want 2", len(evs))
	}
	for _, ev := range evs {
		if ev.LocalUser != tAcctOne || ev.SessionID != 2 {
			t.Fatalf("%s event names %q session %d, want %q session 2", ev.Action, ev.LocalUser, ev.SessionID, tAcctOne)
		}
	}
	if len(rows) != 0 {
		t.Fatalf("DLP on: rows %+v, want none (the DLP event is the record)", rows)
	}
	// DLP off: the same write is the sensor's row, for the same user.
	g.hub.Stop()
	g.only("removable").onFile(usbWrite)
	if _, rows, _, _ = g.got(); len(rows) != 1 || rows[0].File.UserConfidence != ConfidenceSession || rows[0].UserSID != tSIDOne || rows[0].SessionID != 2 {
		t.Fatalf("rows %+v", rows)
	}
}

// Two interactive sessions: the console session's user, user_confidence=console_guess.
func TestTwoSessionsNameTheConsoleUserAsAGuess(t *testing.T) {
	t.Setenv("USERNAME", "SERVICE-HOST$")
	g := newHubRig(t, twoSessions)
	g.dlpOn(domain.DLPPolicy{})
	g.startSource()
	g.only("removable").onFile(usbWrite)
	evs, rows, _, _ := g.got()
	if len(evs) != 1 || evs[0].LocalUser != tAcctTwo || evs[0].SessionID != 3 {
		t.Fatalf("DLP events %+v, want the console user %s in session 3", evs, tAcctTwo)
	}
	if len(rows) != 0 {
		t.Fatalf("DLP on: rows %+v, want none (the DLP event is the record)", rows)
	}
	g.hub.Stop()
	g.only("removable").onFile(usbWrite)
	if _, rows, _, _ = g.got(); len(rows) != 1 || rows[0].UserSID != tSIDTwo || rows[0].SessionID != 3 || rows[0].File.UserConfidence != ConfidenceConsoleGuess {
		t.Fatalf("rows %+v", rows)
	}
}

// A service account or session 0 never appears; with no person signed in the event names nobody
// and no activity row is made.
func TestServiceAccountsAndSessionZeroAreNeverNamed(t *testing.T) {
	t.Setenv("USERNAME", "SERVICE-HOST$")
	g := newHubRig(t, serviceOnly)
	g.dlpOn(domain.DLPPolicy{})
	g.startSource()
	g.only("removable").onFile(usbWrite)
	evs, rows, _, _ := g.got()
	if len(evs) != 1 || evs[0].LocalUser != "" || evs[0].SessionID != 0 {
		t.Fatalf("DLP event %+v names someone, want nobody", evs)
	}
	if len(rows) != 0 {
		t.Fatalf("rows %+v, want none", rows)
	}
	// DLP off, nobody signed in: still no row.
	g.hub.Stop()
	g.only("removable").onFile(usbWrite)
	if _, rows, _, _ = g.got(); len(rows) != 0 {
		t.Fatalf("DLP off, nobody signed in: rows %+v, want none", rows)
	}

	// The service entries do not count as a second session: one person is "session".
	g.sess.set(append(append([]Session(nil), serviceOnly...), Session{ID: 2, SID: tSIDOne, Account: tAcctOne}))
	g.dlpOn(domain.DLPPolicy{})
	g.only("removable").onFile(usbWrite)
	evs, _, _, _ = g.got()
	if len(evs) != 2 || evs[1].LocalUser != tAcctOne {
		t.Fatalf("events %+v", evs)
	}
	g.hub.Stop()
	g.only("removable").onFile(usbWrite)
	if _, rows, _, _ = g.got(); len(rows) != 1 || rows[0].File.UserConfidence != ConfidenceSession {
		t.Fatalf("rows %+v", rows)
	}
}

func TestAttributeRules(t *testing.T) {
	cases := []struct {
		name string
		list []Session
		sid  string
		conf string
	}{
		{"none", nil, "", ""},
		{"one", oneSession, tSIDOne, ConfidenceSession},
		{"one not on the console", []Session{{ID: 4, SID: tSIDTwo}}, tSIDTwo, ConfidenceSession},
		{"two", twoSessions, tSIDTwo, ConfidenceConsoleGuess},
		{"two, no console user", []Session{{ID: 2, SID: tSIDOne}, {ID: 3, SID: tSIDTwo}}, "", ""},
		{"service only", serviceOnly, "", ""},
		{"azure ad", []Session{{ID: 5, SID: "S-1-12-1-1000000001-1000000002-1000000003-1000000004"}}, "S-1-12-1-1000000001-1000000002-1000000003-1000000004", ConfidenceSession},
		{"session 0 user", []Session{{ID: 0, SID: tSIDOne, Console: true}}, "", ""},
		{"virtual account", []Session{{ID: 2, SID: "S-1-5-80-1000000001"}}, "", ""},
	}
	for _, c := range cases {
		s, conf, ok := attribute(c.list)
		if ok != (c.sid != "") || s.SID != c.sid || conf != c.conf {
			t.Errorf("%s: got %+v %q %v, want %s %q", c.name, s, conf, ok, c.sid, c.conf)
		}
	}
}

// --- Through the real sensor -----------------------------------------------------------------------

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *testClock) Add(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

type allTrays struct{}

func (allTrays) Alive(int) bool { return true }

type capturePoster struct {
	mu      sync.Mutex
	batches []domain.ActivityBatch
}

func (p *capturePoster) PostActivityEvents(_ context.Context, _ string, b domain.ActivityBatch) (domain.ActivityAnswer, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.batches = append(p.batches, b)
	return domain.ActivityAnswer{Accepted: len(b.Events)}, nil
}

func sensorPolicy(on bool) []byte {
	if !on {
		return []byte(`{"v":1,"on":false}`)
	}
	return []byte(fmt.Sprintf(`{"v":1,"on":true,"users":[{"sid":%q,"account":%q}],"kinds":["file_usb_write","file_sync_write"],"retention_days":30,"notice":{"version":1,"contact":"synthetic desk","lang":"en"},"changed_at":"2027-01-12T09:00:00Z"}`, tSIDOne, tAcctOne))
}

func newSensorRig(t *testing.T) (*hubRig, *activity.Sensor, *testClock) {
	t.Helper()
	g := newHubRig(t, oneSession)
	g.scanForbidden = true
	clk := &testClock{now: time.Date(2027, 1, 12, 9, 0, 0, 0, time.UTC)}
	ids := 0
	s := activity.New(activity.Config{
		Dir:      t.TempDir(),
		Key:      func() ([]byte, error) { return []byte("0123456789abcdef0123456789abcdef"), nil },
		Now:      clk.Now,
		Sources:  []activity.Source{g.src},
		Sessions: SensorSessions{Lister: g.sess},
		Trays:    allTrays{},
		NewID:    func() string { ids++; return fmt.Sprintf("00000000-0000-4000-8000-%012d", ids) },
		BootID:   "6f1c2b9e-0d4a-4d7e-9a51-3c2f8e0b7a10",
	})
	return g, s, clk
}

// A USB write with DLP off becomes a file_usb_write row the sensor keeps and flushes.
func TestAUSBWriteBecomesARowTheSensorSends(t *testing.T) {
	g, s, clk := newSensorRig(t)
	ctx := context.Background()
	s.Apply(ctx, sensorPolicy(true), true)
	if !s.AckNotice(2, 1) {
		t.Fatal("notice ack refused")
	}
	g.only("removable").onFile(usbWrite)
	clk.Add(11 * time.Minute) // the row's collapse window closes
	s.Apply(ctx, sensorPolicy(true), true)
	post := &capturePoster{}
	if err := s.Flush(ctx, post, "tok"); err != nil {
		t.Fatal(err)
	}
	if len(post.batches) != 1 || len(post.batches[0].Events) != 1 {
		t.Fatalf("batches %+v", post.batches)
	}
	ev := post.batches[0].Events[0]
	if ev.Kind != activity.KindFileUSB || ev.UserSID != tSIDOne || ev.SessionID != 2 || ev.File == nil ||
		ev.File.SHA256 != tHash || ev.File.UserConfidence != ConfidenceSession || ev.File.DestClass != domain.DestUSB {
		t.Fatalf("event %+v file %+v", ev, ev.File)
	}
}

// Start → Stop → Start through the sensor: the source follows, and the sensor counts no restart
// (it stopped the source itself). A source stopped by someone else is counted once.
func TestStartStopStartKeepsTheRestartCountRight(t *testing.T) {
	g, s, _ := newSensorRig(t)
	ctx := context.Background()
	s.Apply(ctx, sensorPolicy(true), true)
	if !g.src.Running() || len(g.kit.of("removable")) != 1 {
		t.Fatal("sensor on: source not started")
	}
	s.Apply(ctx, sensorPolicy(false), true)
	if g.src.Running() {
		t.Fatal("sensor off: source still running")
	}
	waitEnded(t, g.kit.of("removable")[0])
	s.Apply(ctx, sensorPolicy(true), true)
	if !g.src.Running() || len(g.kit.of("removable")) != 2 {
		t.Fatal("sensor on again: source not started again")
	}
	s.Apply(ctx, sensorPolicy(true), true) // a further tick changes nothing
	if n := s.Counters().SourceRestarts; n != 0 {
		t.Fatalf("source_restarts=%d after on/off/on, want 0", n)
	}
	if n := len(g.kit.of("removable")); n != 2 {
		t.Fatalf("%d removable watchers made, want 2", n)
	}
	_ = g.src.Stop() // stopped outside the sensor
	s.Apply(ctx, sensorPolicy(true), true)
	if n := s.Counters().SourceRestarts; n != 1 || !g.src.Running() {
		t.Fatalf("after an outside stop: source_restarts=%d running=%v, want 1 true", n, g.src.Running())
	}
}

// --- Static guards ---------------------------------------------------------------------------------

// Clipboard and print are never started by the sensor: the hub and the source do not know them.
func TestTheSensorNeverStartsClipboardOrPrint(t *testing.T) {
	for _, f := range []string{"hub.go", "activity_source.go", "sync.go", "sessions.go"} {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"NewClipboardWatcher", "NewPrintWatcher", "ClipboardWatcher", "PrintWatcher"} {
			if strings.Contains(string(raw), name) {
				t.Fatalf("%s names %s", f, name)
			}
		}
	}
}

// The activity path never calls the content scanner (HN-T06): the source file does not name it,
// and only the hub's DLP path does.
func TestTheActivityPathNamesNoContentScanner(t *testing.T) {
	raw, err := os.ReadFile("activity_source.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"ScanFileText", "PrimaryHit", "NewFileEvent", "NewSessionFileEvent", ".scan("} {
		if strings.Contains(string(raw), name) {
			t.Fatalf("activity_source.go names %s", name)
		}
	}
}
