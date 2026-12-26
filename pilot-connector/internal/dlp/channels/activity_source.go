package channels

import (
	"errors"
	"os"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/activity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/content"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 AS-6: the endpoint activity sensor's file source. It runs the removable-drive and sync-folder
// watchers for the sensor, sharing the hub's watchers with DLP (design §3.8), and hands each USB
// or sync-folder write DLP does not record to the sensor as a file_usb_write or file_sync_write
// row: with DLP on for the channel, the DLP event is the record (design §3.4, no double record).
// Nothing reads the content of a row's file: name, size and SHA-256 only (HN-T06). The direction
// is channels → activity: internal/activity never imports DLP.
//
// The sensor starts and stops it (activity.Source); its gate decides what is kept.

// Hash caps for activity rows (design §3.11): a bigger file gets hash_status=too_large and is not
// read.
const (
	removableHashCap = 64 << 20
	otherHashCap     = 256 << 20
)

// ActivitySource is the sensor's file source on a hub.
type ActivitySource struct {
	hub     *Hub
	mu      sync.Mutex
	running bool
}

var _ activity.Source = (*ActivitySource)(nil)

// NewActivitySource is the sensor's file source on the hub DLP uses.
func NewActivitySource(h *Hub) *ActivitySource { return &ActivitySource{hub: h} }

// Start runs the watchers for the sensor. It does not call sink before it returns.
func (s *ActivitySource) Start(sink func(activity.Raw)) error {
	if sink == nil {
		return errors.New("activity file source: no sink")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hub.setSink(sink)
	s.running = true
	return nil
}

// Stop ends the watchers only the sensor needed. Safe when already stopped. It does not wait for
// a write in flight: one that reaches the sensor after Stop is dropped by its gate.
func (s *ActivitySource) Stop() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.hub.setSink(nil)
	s.running = false
	return nil
}

// SetWants gives the source the sensor's Wants (Sensor.Wants, W7 integration). The source asks it
// before it reads a write's file: a kind or a person the sensor would drop is never hashed.
func (s *ActivitySource) SetWants(wants func(kind string, sessionID int, userSID string) bool) {
	s.hub.setWants(wants)
}

func (s *ActivitySource) Running() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.running
}

// activityKind is the row kind of a destination class, "" for one the sensor does not record
// (burn, network share, clipboard, print).
func activityKind(destClass string) string {
	switch destClass {
	case domain.DestUSB:
		return activity.KindFileUSB
	case domain.DestSyncFolder:
		return activity.KindFileSync
	}
	return ""
}

func hashCap(destClass string) int64 {
	if destClass == domain.DestUSB {
		return removableHashCap
	}
	return otherHashCap
}

// activityRow builds the sensor's row for a write DLP does not record: name, size and hash only.
func (h *Hub) activityRow(kind string, fw FileWrite, who Session, conf string) activity.Raw {
	f := &domain.ActivityFile{
		Name:           baseName(fw.Path),
		Path:           fw.Path,
		DestClass:      fw.DestClass,
		DestLabel:      fw.DestLabel,
		UserConfidence: conf,
	}
	if fw.Owner != nil {
		f.Path = displayPath(fw.Path, fw.Owner.Profile)
	}
	f.SHA256, f.Size, f.HashStatus = h.hashFile(fw.Path, hashCap(fw.DestClass))
	return activity.Raw{Kind: kind, SessionID: who.ID, UserSID: who.SID, UserAccount: who.Account, File: f}
}

// hashForActivity streams the file's SHA-256, or says why not. It never scans content.
func hashForActivity(path string, max int64) (string, int64, string) {
	st, err := os.Stat(path)
	if err != nil || !st.Mode().IsRegular() {
		return "", 0, "unavailable"
	}
	if st.Size() > max {
		return "", st.Size(), "too_large"
	}
	sum, n, err := content.HashFileStream(path)
	if err != nil {
		return "", st.Size(), "unavailable"
	}
	return sum, n, "ok"
}
