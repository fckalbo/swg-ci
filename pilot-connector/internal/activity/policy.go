// Package activity is the endpoint activity sensor's agent core (W7 AS-4): the policy read from
// the desired state, the per-session gate and the notice, collapse and caps, the encrypted spool,
// and the flush over the HTTPS control plane. Sources (ETW program starts, file events) plug in
// through Source (AS-5, AS-6). Design: reports/w7-endpoint-activity-plan.md; wire contract:
// testdata/contract_v1.json.
//
// It records program starts and a few file events, for an investigation. It blocks nothing, it
// is not antivirus or EDR, and it never records what a person types, sees, copies or opens.
package activity

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Kinds of record (contract v1).
const (
	KindProgramStart = "program_start"
	KindFileUSB      = "file_usb_write"
	KindFileSync     = "file_sync_write"
)

// Limits of contract v1 and design §3.6.
const (
	EventsPath            = "/pilot/activity/events"
	MaxBatchEvents        = 200
	MaxBatchBytes         = 256 << 10
	MaxPath               = 1024
	MaxName               = 256
	MinRetentionDays      = 7
	MaxRetentionDays      = 90
	MaxProgramRowsPerHour = 600
	MaxFileRowsPerHour    = 1000
)

var knownKinds = map[string]bool{KindProgramStart: true, KindFileUSB: true, KindFileSync: true}

// User is a person the appliance enabled on this PC.
type User struct {
	SID     string `json:"sid"`
	Account string `json:"account"`
}

// Notice is the employee notice the tray shows before anything is kept (founder D15).
type Notice struct {
	Version int    `json:"version"`
	Contact string `json:"contact"`
	Lang    string `json:"lang"`
}

// Policy is the desired state's activity block. On is true only when the whole block was read.
type Policy struct {
	On            bool
	Users         []User
	Kinds         []string
	RetentionDays int
	Notice        Notice
}

// Enabled reports whether a SID is one of the people the appliance listed for this PC.
func (p Policy) Enabled(sid string) bool {
	if !p.On || sid == "" {
		return false
	}
	for _, u := range p.Users {
		if strings.EqualFold(u.SID, sid) {
			return true
		}
	}
	return false
}

func (p Policy) kind(k string) bool {
	for _, x := range p.Kinds {
		if x == k {
			return true
		}
	}
	return false
}

// ParsePolicy reads the activity block. A missing block, on:false, an unknown v, an unknown field
// or kind, a retention out of 7-90 days, or a missing notice reads off: the agent fails towards
// privacy (design §3.8).
func ParsePolicy(raw json.RawMessage) Policy {
	off := Policy{}
	if len(bytes.TrimSpace(raw)) == 0 {
		return off
	}
	var b struct {
		V             *int     `json:"v"`
		On            bool     `json:"on"`
		Users         []User   `json:"users"`
		Kinds         []string `json:"kinds"`
		RetentionDays int      `json:"retention_days"`
		Notice        *Notice  `json:"notice"`
		ChangedAt     string   `json:"changed_at"`
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&b); err != nil {
		return off
	}
	if b.V == nil || *b.V != 1 || !b.On {
		return off
	}
	if b.RetentionDays < MinRetentionDays || b.RetentionDays > MaxRetentionDays {
		return off
	}
	if b.Notice == nil || b.Notice.Version <= 0 {
		return off
	}
	if len(b.Kinds) == 0 {
		return off
	}
	for _, k := range b.Kinds {
		if !knownKinds[k] {
			return off
		}
	}
	var users []User
	for _, u := range b.Users {
		if strings.TrimSpace(u.SID) == "" || serviceSID(u.SID) {
			continue
		}
		users = append(users, u)
	}
	return Policy{On: true, Users: users, Kinds: b.Kinds, RetentionDays: b.RetentionDays, Notice: *b.Notice}
}

// serviceSID: LocalSystem, LocalService, NetworkService, NT SERVICE\*, window-manager and font
// driver accounts. Never a person (design §1.2).
func serviceSID(sid string) bool {
	s := strings.ToUpper(strings.TrimSpace(sid))
	switch s {
	case "S-1-5-18", "S-1-5-19", "S-1-5-20":
		return true
	}
	for _, p := range []string{"S-1-5-80-", "S-1-5-90-", "S-1-5-96-", "S-1-5-82-", "S-1-5-83-"} {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return !strings.HasPrefix(s, "S-1-5-21-") && !strings.HasPrefix(s, "S-1-12-1-")
}
