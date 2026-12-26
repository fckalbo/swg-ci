package domain

import (
	"fmt"
	"time"
)

// W7 endpoint activity sensor: the wire types of contract v1
// (internal/activity/testdata/contract_v1.json, design reports/w7-endpoint-activity-plan.md §3.4).
// Exactly the contract's fields: a test fails if one is added or removed.

// Activity states, as the heartbeat reports them.
const (
	ActivityOff           = "off"
	ActivityArmed         = "armed"
	ActivityNoticePending = "notice_pending"
	ActivityCollecting    = "collecting"
	// ActivityExpired: no authenticated answer for 24 hours; nothing new is recorded and the
	// unsent spool is kept until an authenticated answer turns the sensor on or off.
	ActivityExpired = "expired"
)

// ActivityEvent is one record: a program start, or a file written to a USB drive or a sync folder.
// Program or File, never both.
type ActivityEvent struct {
	EventID     string           `json:"event_id"`
	Seq         int64            `json:"seq"`
	Kind        string           `json:"kind"`
	OccurredAt  string           `json:"occurred_at"`
	LastAt      string           `json:"last_at"`
	Count       int              `json:"count"`
	UserSID     string           `json:"user_sid"`
	UserAccount string           `json:"user_account"`
	SessionID   int              `json:"session_id"`
	Program     *ActivityProgram `json:"program,omitempty"`
	File        *ActivityFile    `json:"file,omitempty"`
	Storm       bool             `json:"storm"`
}

// ActivityProgram is what is kept of a started program: no command line, no parent, no window.
type ActivityProgram struct {
	Name          string `json:"name"`
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
	HashStatus    string `json:"hash_status"`
	Size          int64  `json:"size"`
	Signature     string `json:"signature"`
	Publisher     string `json:"publisher"`
	OriginalName  string `json:"original_name"`
	FromRemovable bool   `json:"from_removable"`
}

// ActivityFile is what is kept of a written file: never its content.
type ActivityFile struct {
	Name           string `json:"name"`
	Path           string `json:"path"`
	Size           int64  `json:"size"`
	SHA256         string `json:"sha256"`
	HashStatus     string `json:"hash_status"`
	DestClass      string `json:"dest_class"`
	DestLabel      string `json:"dest_label"`
	UserConfidence string `json:"user_confidence"`
}

// ActivitySensor counts what the sensor lost, dropped or deleted since the service started.
type ActivitySensor struct {
	EtwLost        int64 `json:"etw_lost"`
	DroppedFull    int64 `json:"dropped_full"`
	DroppedAge     int64 `json:"dropped_age"`
	DeletedOnOff   int64 `json:"deleted_on_off"`
	StormCollapsed int64 `json:"storm_collapsed"`
	SourceRestarts int64 `json:"source_restarts"`
}

// ActivityBatch is the body of POST /pilot/activity/events.
type ActivityBatch struct {
	V      int             `json:"v"`
	SentAt string          `json:"sent_at"`
	BootID string          `json:"boot_id"`
	Sensor ActivitySensor  `json:"sensor"`
	Events []ActivityEvent `json:"events"`
}

// ActivityAnswer is the appliance's count of a batch.
type ActivityAnswer struct {
	Accepted          int `json:"accepted"`
	Duplicates        int `json:"duplicates"`
	RefusedNotEnabled int `json:"refused_not_enabled"`
}

// SessionUser is an interactive session on the PC (never a service account, never session 0).
type SessionUser struct {
	SID       string `json:"sid"`
	Account   string `json:"account"`
	SessionID int    `json:"session_id"`
	// State is set by the sensor for the heartbeat: not_listed, notice_pending, collecting,
	// tray_closed. Empty from the session list.
	State string `json:"state,omitempty"`
}

// ActivityReport is what the sensor tells the heartbeat each tick.
type ActivityReport struct {
	State        string
	SessionUsers []SessionUser
	Sensor       *ActivitySensor
}

// ActivityPostError is a refused POST /pilot/activity/events: 403 ACTIVITY_OFF, 429 with
// Retry-After, 422 (too big or an unknown field), or any other status.
type ActivityPostError struct {
	Status     int
	Code       string
	RetryAfter time.Duration
}

func (e *ActivityPostError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("activity events: HTTP %d %s", e.Status, e.Code)
	}
	return fmt.Sprintf("activity events: HTTP %d", e.Status)
}
