package channels

import (
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/activity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 integration (build plan §10): one session list for DLP and the sensor, and one Sensor.Wants
// that the file source asks before it reads a file. Synthetic SIDs and accounts only.

// The sensor's session list is the hub's list, with AS-7's rule (moved here from
// internal/activity/sessions_test.go when the two providers were merged): never session 0, never a
// session nobody is logged on to, never a service, window-manager or font-driver account, never a
// session whose user could not be read, one row per session (the first wins). Each row passes
// listedSession first, the check the Windows reader (sessions_windows.go) makes on each WTS row.
func TestSensorSessionsKeepOnlySignedInPeople(t *testing.T) {
	rows := []struct {
		state uint32
		s     Session
	}{
		{wtsActive, Session{ID: 0, SID: "S-1-5-18", Account: `NT AUTHORITY\SYSTEM`}},         // services
		{wtsActive, Session{ID: 1, SID: "S-1-5-90-0-1", Account: `Window Manager\DWM-1`}},    // window manager
		{wtsActive, Session{ID: 2, SID: tSIDOne, Account: tAcctOne}},                         // a person
		{wtsListen, Session{ID: 3, SID: tSIDTwo, Account: tAcctTwo}},                         // listening, no logon
		{wtsActive, Session{ID: 4, SID: "", Account: ""}},                                    // token not readable
		{wtsActive, Session{ID: 5, SID: "S-1-5-96-0-5", Account: `Font Driver Host\UMFD-5`}}, // font driver
		{wtsActive, Session{ID: 6, SID: "S-1-5-21-1000000001-1000000002-1000000003-1107", Account: ""}},
		{wtsDisconnected, Session{ID: 7, SID: "S-1-5-21-1000000001-1000000002-1000000003-1108"}}, // switched away: signed in
		{wtsActive, Session{ID: 2, SID: tSIDTwo, Account: tAcctTwo}},                             // a second row for session 2: the first wins
		{wtsActive, Session{ID: -1, SID: tSIDTwo, Account: tAcctTwo}},
	}
	list := &fakeSessionList{}
	for _, r := range rows {
		if listedSession(uint32(r.s.ID), r.state) {
			list.list = append(list.list, r.s)
		}
	}
	got := SensorSessions{Lister: list}.Interactive()
	want := []domain.SessionUser{
		{SID: tSIDOne, Account: tAcctOne, SessionID: 2},
		{SID: "S-1-5-21-1000000001-1000000002-1000000003-1107", SessionID: 6},
		{SID: "S-1-5-21-1000000001-1000000002-1000000003-1108", SessionID: 7},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	if got := (SensorSessions{}).Interactive(); len(got) != 0 {
		t.Fatalf("no list: %+v", got)
	}
	if got := (SensorSessions{Lister: &fakeSessionList{}}).Interactive(); len(got) != 0 {
		t.Fatalf("empty list: %+v", got)
	}
}

// The engine's hub and the sensor read one list: Hub.Sessions is the list the hub attributes
// writes with.
func TestTheHubSharesItsSessionList(t *testing.T) {
	g := newHubRig(t, oneSession)
	if g.hub.Sessions() != SessionLister(g.sess) {
		t.Fatal("Hub.Sessions is not the list the hub names writes with")
	}
}

type wantsLog struct {
	mu     sync.Mutex
	answer bool
	asked  []string
}

func (w *wantsLog) wants(kind string, sessionID int, sid string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.asked = append(w.asked, kind+"|"+sid+"|"+strconv.Itoa(sessionID))
	return w.answer
}

func (w *wantsLog) set(answer bool) {
	w.mu.Lock()
	w.answer = answer
	w.mu.Unlock()
}

// The file source asks the sensor's Wants before it reads a file: a write the sensor would drop is
// never hashed and never handed over; one it wants is hashed once.
func TestNoFileIsReadForAWriteTheSensorDoesNotWant(t *testing.T) {
	g := newHubRig(t, oneSession)
	g.scanForbidden = true
	w := &wantsLog{}
	g.src.SetWants(w.wants)
	g.startSource()
	g.only("removable").onFile(usbWrite)
	syncWrite := FileWrite{Path: `C:\Users\user.one\OneDrive\q4.xlsx`, DestClass: domain.DestSyncFolder, DestLabel: "OneDrive",
		Action: "write", Owner: &Session{ID: 2, SID: tSIDOne, Account: tAcctOne, Profile: `C:\Users\user.one`}}
	g.only("sync").onFile(syncWrite)
	_, rows, _, hashes := g.got()
	if hashes != 0 || len(rows) != 0 {
		t.Fatalf("unwanted writes: %d files read, %d rows; want none", hashes, len(rows))
	}
	w.mu.Lock()
	asked := append([]string(nil), w.asked...)
	w.mu.Unlock()
	if want := []string{activity.KindFileUSB + "|" + tSIDOne + "|2", activity.KindFileSync + "|" + tSIDOne + "|2"}; !reflect.DeepEqual(asked, want) {
		t.Fatalf("Wants asked %v, want %v", asked, want)
	}

	w.set(true)
	g.only("removable").onFile(usbWrite)
	_, rows, _, hashes = g.got()
	if hashes != 1 || len(rows) != 1 || rows[0].Kind != activity.KindFileUSB {
		t.Fatalf("a wanted write: %d files read, rows %+v; want one of each", hashes, rows)
	}
}
