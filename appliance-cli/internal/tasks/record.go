package tasks

import (
	"encoding/json"
	"strings"
	"time"
)

type State string

const (
	StateRunning   State = "running"
	StateWaiting   State = "waiting"
	StateDone      State = "done"
	StateFailed    State = "failed"
	StateCancelled State = "cancelled"
)

type I18n struct {
	Key    string         `json:"key"`
	Params map[string]any `json:"params,omitempty"`
}

type Measure struct {
	Unit  string   `json:"unit"`
	Done  float64  `json:"done"`
	Total *float64 `json:"total"`
}

type Step struct {
	NameKey string `json:"-"`
	Name    *I18n  `json:"name,omitempty"`
	State   string `json:"state"`
	TookS   *int   `json:"took_s,omitempty"`
}

type ErrorInfo struct {
	Detail     string `json:"detail"`
	Next       *I18n  `json:"next,omitempty"`
	LogPath    string `json:"log_path,omitempty"`
	LogService string `json:"log_service,omitempty"`
}

type Record struct {
	ID          string         `json:"id"`
	Kind        string         `json:"kind"`
	Title       I18n           `json:"title"`
	StartedBy   string         `json:"started_by"`
	StartedAt   time.Time      `json:"started_at"`
	UpdatedAt   time.Time      `json:"updated_at"`
	EndedAt     *time.Time     `json:"ended_at"`
	State       State          `json:"state"`
	WaitingOn   *I18n          `json:"waiting_on"`
	Now         *I18n          `json:"now"`
	Steps       []Step         `json:"steps"`
	Measure     *Measure       `json:"measure"`
	Leave       []string       `json:"leave"`
	Cancellable bool           `json:"cancellable"`
	Result      map[string]any `json:"result"`
	Error       *ErrorInfo     `json:"error"`
	Scope       map[string]any `json:"scope"`
	Visibility  []string       `json:"visibility"`
	Source      string         `json:"source"`
}

func (r Record) MarshalJSON() ([]byte, error) {
	type alias Record
	aux := struct {
		alias
		StartedAt string  `json:"started_at"`
		UpdatedAt string  `json:"updated_at"`
		EndedAt   *string `json:"ended_at"`
	}{
		alias:     alias(r),
		StartedAt: r.StartedAt.UTC().Format(time.RFC3339),
		UpdatedAt: r.UpdatedAt.UTC().Format(time.RFC3339),
	}
	if r.EndedAt != nil {
		s := r.EndedAt.UTC().Format(time.RFC3339)
		aux.EndedAt = &s
	}
	return json.Marshal(aux)
}

func (r *Record) UnmarshalJSON(data []byte) error {
	type alias Record
	aux := struct {
		*alias
		StartedAt string  `json:"started_at"`
		UpdatedAt string  `json:"updated_at"`
		EndedAt   *string `json:"ended_at"`
	}{alias: (*alias)(r)}
	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}
	r.StartedAt = parseFlexibleTime(aux.StartedAt)
	r.UpdatedAt = parseFlexibleTime(aux.UpdatedAt)
	if aux.EndedAt != nil {
		t := parseFlexibleTime(*aux.EndedAt)
		r.EndedAt = &t
	}
	return nil
}

func parseFlexibleTime(s string) time.Time {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t
	}
	if strings.HasSuffix(s, "Z") {
		if t, err := time.Parse("2006-01-02T15:04:05Z", s); err == nil {
			return t
		}
	}
	t, _ := time.Parse(time.RFC3339Nano, s)
	return t
}
