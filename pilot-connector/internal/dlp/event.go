package dlp

import (
	"crypto/rand"
	"encoding/hex"
	"os"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/content"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// Event is a visibility/enforcement record for endpoint channels.
type Event struct {
	CorrelationID string `json:"correlation_id,omitempty"`
	Path          string `json:"path"`
	FileName      string `json:"file_name,omitempty"`
	FileHash      string `json:"file_hash,omitempty"`
	FileSize      int64  `json:"file_size,omitempty"`
	Mime          string `json:"mime,omitempty"`
	DestClass     string `json:"dest_class"`
	DestLabel     string `json:"dest_label,omitempty"`
	Action        string `json:"action"`
	OccurredAt    string `json:"occurred_at,omitempty"`
	LocalUser     string `json:"local_user,omitempty"`
	Label         string `json:"label,omitempty"`
	Justification string `json:"justification,omitempty"`
	ProcessName   string `json:"process_name,omitempty"`
	ProcessID     int    `json:"process_id,omitempty"`
	SessionID     int    `json:"session_id,omitempty"`
	ContentHit    string `json:"content_hit,omitempty"`
}

// Batch is the POST /pilot/dlp/events body.
type Batch struct {
	Events []Event `json:"events"`
}

// Policy is a subset of the sidecar DLP policy snapshot.
type Policy struct {
	Version         int      `json:"version"`
	CompanyMarkers  []string `json:"company_markers"`
	SyncFolderRoots []string `json:"sync_folder_roots"`
	Endpoint        struct {
		Visibility           bool `json:"visibility"`
		Enforce              bool `json:"enforce"`
		RequireJustification bool `json:"require_justification"`
		WatermarkOutbound    bool `json:"watermark_outbound"`
		EncryptToUSB         bool `json:"encrypt_to_usb"`
	} `json:"endpoint"`
	License map[string]bool `json:"license"`
}

// HashFile streams SHA-256 (no full-file RAM load).
func HashFile(path string) (string, int64, error) {
	return content.HashFileStream(path)
}

func NewCorrelationID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return "ep-" + hex.EncodeToString(b[:])
}

// NewFileEvent is a file event that names the process's own user (USERNAME): right for a sensor
// that runs in the person's session (the CLI). The service names the session's user instead
// (NewSessionFileEvent).
func NewFileEvent(path, destClass, destLabel, action string) Event {
	return NewSessionFileEvent(path, destClass, destLabel, action, os.Getenv("USERNAME"), 0)
}

// NewSessionFileEvent is a file event (streamed hash, 64 KiB content scan) that names user, the
// interactive session's DOMAIN\name, and its session id. The service runs as LocalSystem in
// session 0, so its own USERNAME is never the person (W7 AS-6, F-3). An empty user names nobody.
func NewSessionFileEvent(path, destClass, destLabel, action, user string, sessionID int) Event {
	name := path
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '\\' || path[i] == '/' {
			name = path[i+1:]
			break
		}
	}
	ev := Event{
		CorrelationID: NewCorrelationID(),
		Path:          path,
		FileName:      name,
		DestClass:     destClass,
		DestLabel:     destLabel,
		Action:        action,
		OccurredAt:    time.Now().UTC().Format(time.RFC3339),
		LocalUser:     user,
		SessionID:     sessionID,
	}
	if h, sz, err := HashFile(path); err == nil {
		ev.FileHash = h
		ev.FileSize = sz
	} else if st, err2 := os.Stat(path); err2 == nil {
		ev.FileSize = st.Size()
	}
	hits := content.ScanFileText(path, 64*1024)
	if sig, label := content.PrimaryHit(hits); sig != "" {
		ev.ContentHit = sig
		ev.Label = label
	}
	return ev
}

// ToDomain maps to control-plane DLPEvent.
func (ev Event) ToDomain() domain.DLPEvent {
	return domain.DLPEvent{
		CorrelationID: ev.CorrelationID,
		Path:          ev.Path,
		FileName:      ev.FileName,
		FileHash:      ev.FileHash,
		FileSize:      ev.FileSize,
		Mime:          ev.Mime,
		DestClass:     ev.DestClass,
		DestLabel:     ev.DestLabel,
		Action:        ev.Action,
		OccurredAt:    ev.OccurredAt,
		LocalUser:     ev.LocalUser,
		Label:         ev.Label,
		Justification: ev.Justification,
		ProcessName:   ev.ProcessName,
		ProcessID:     ev.ProcessID,
		SessionID:     ev.SessionID,
		ContentHit:    ev.ContentHit,
	}
}

// FromDomain rebuilds a local Event.
func FromDomain(d domain.DLPEvent) Event {
	return Event{
		CorrelationID: d.CorrelationID,
		Path:          d.Path,
		FileName:      d.FileName,
		FileHash:      d.FileHash,
		FileSize:      d.FileSize,
		Mime:          d.Mime,
		DestClass:     d.DestClass,
		DestLabel:     d.DestLabel,
		Action:        d.Action,
		OccurredAt:    d.OccurredAt,
		LocalUser:     d.LocalUser,
		Label:         d.Label,
		Justification: d.Justification,
		ProcessName:   d.ProcessName,
		ProcessID:     d.ProcessID,
		SessionID:     d.SessionID,
		ContentHit:    d.ContentHit,
	}
}
