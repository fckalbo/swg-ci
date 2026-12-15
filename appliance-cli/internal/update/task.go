package update

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Task is the D-3 / UX §4.6 host task record.
type Task struct {
	ID          string     `json:"id"`
	Kind        string     `json:"kind"`
	Title       I18n       `json:"title"`
	StartedBy   string     `json:"started_by"`
	StartedAt   string     `json:"started_at"`
	UpdatedAt   string     `json:"updated_at"`
	EndedAt     *string    `json:"ended_at"`
	State       string     `json:"state"` // running|waiting|failed|done|cancelled
	WaitingOn   *I18n      `json:"waiting_on"`
	Now         I18n       `json:"now"`
	Steps       []TaskStep `json:"steps"`
	Measure     *Measure   `json:"measure"`
	Leave       []string   `json:"leave"`
	Cancellable bool       `json:"cancellable"`
	Result      any        `json:"result"`
	Error       *TaskError `json:"error"`
	Scope       any        `json:"scope"`
	Visibility  []string   `json:"visibility"`
}

// I18n is an i18n key plus params (never server prose except error.detail).
type I18n struct {
	Key    string         `json:"key"`
	Params map[string]any `json:"params"`
}

// TaskStep is one Long-task step.
type TaskStep struct {
	Name  I18n   `json:"name"`
	State string `json:"state"` // pending|current|done|failed
	TookS *int   `json:"took_s,omitempty"`
}

// Measure is honest progress (no % without total; no 100 unless done).
type Measure struct {
	Unit  string `json:"unit"`
	Done  int64  `json:"done"`
	Total *int64 `json:"total"`
}

// TaskError is the only free-text surface (detail must not hold secrets).
type TaskError struct {
	Detail     string  `json:"detail"`
	Next       *I18n   `json:"next"`
	LogPath    string  `json:"log_path"`
	LogService *string `json:"log_service"`
}

// NewUpdateTask builds the §5.1 update Long task skeleton.
func NewUpdateTask(startedBy string, imageTotal int64, sizeBytes int64) *Task {
	now := time.Now().UTC().Format(time.RFC3339)
	id := "t-" + randomID(6)
	totalImg := imageTotal
	totalBytes := sizeBytes
	return &Task{
		ID:        id,
		Kind:      "update",
		Title:     I18n{Key: "task.title.update", Params: map[string]any{}},
		StartedBy: startedBy,
		StartedAt: now,
		UpdatedAt: now,
		State:     "running",
		Now:       I18n{Key: "task.now.updateRead", Params: map[string]any{}},
		Steps: []TaskStep{
			{Name: I18n{Key: "task.step.updateRead", Params: map[string]any{}}, State: "current"},
			{Name: I18n{Key: "task.step.updateVerify", Params: map[string]any{}}, State: "pending"},
			{Name: I18n{Key: "task.step.updateLoad", Params: map[string]any{}}, State: "pending"},
			{Name: I18n{Key: "task.step.updateRestart", Params: map[string]any{}}, State: "pending"},
			{Name: I18n{Key: "task.step.updateHealth", Params: map[string]any{}}, State: "pending"},
		},
		Measure:    &Measure{Unit: "bytes", Done: 0, Total: &totalBytes},
		Leave:      []string{"page_ok"},
		Visibility: []string{"admin", "superadmin", "auditor"},
		Result:     map[string]any{"image_total": totalImg},
	}
}

// NewRollbackTask builds the §5.2 rollback Long task skeleton.
func NewRollbackTask(startedBy string, imageTotal int64, previousVersion string) *Task {
	now := time.Now().UTC().Format(time.RFC3339)
	id := "t-" + randomID(6)
	totalImg := imageTotal
	return &Task{
		ID:        id,
		Kind:      "rollback",
		Title:     I18n{Key: "task.title.rollback", Params: map[string]any{"previous_version": previousVersion}},
		StartedBy: startedBy,
		StartedAt: now,
		UpdatedAt: now,
		State:     "running",
		Now:       I18n{Key: "task.now.rollbackPick", Params: map[string]any{}},
		Steps: []TaskStep{
			{Name: I18n{Key: "task.step.rollbackPick", Params: map[string]any{}}, State: "current"},
			{Name: I18n{Key: "task.step.updateLoad", Params: map[string]any{}}, State: "pending"},
			{Name: I18n{Key: "task.step.updateRestart", Params: map[string]any{}}, State: "pending"},
			{Name: I18n{Key: "task.step.updateHealth", Params: map[string]any{}}, State: "pending"},
		},
		Measure:    &Measure{Unit: "images", Done: 0, Total: &totalImg},
		Leave:      []string{"page_ok", "no_power_off"},
		Visibility: []string{"admin", "superadmin", "auditor"},
	}
}

func randomID(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)[:n]
}

// WriteTask atomically writes /var/lib/amastan/tasks/<id>.json (0640).
func WriteTask(t *Task) error {
	if t == nil || t.ID == "" {
		return fmt.Errorf("update: empty task")
	}
	if err := os.MkdirAll(TasksDir(), 0o750); err != nil {
		return err
	}
	t.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	path := filepath.Join(TasksDir(), t.ID+".json")
	return atomicWrite(path, raw, 0o640)
}

// SetStep marks step index current and prior done; adjusts leave for update steps 3–4 (0-based 2–3).
func (t *Task) SetStep(idx int, nowKey string, measure *Measure) {
	for i := range t.Steps {
		switch {
		case i < idx:
			if t.Steps[i].State != "failed" {
				t.Steps[i].State = "done"
			}
		case i == idx:
			t.Steps[i].State = "current"
		default:
			if t.Steps[i].State != "failed" {
				t.Steps[i].State = "pending"
			}
		}
	}
	t.Now = I18n{Key: nowKey, Params: map[string]any{}}
	if measure != nil {
		t.Measure = measure
	}
	if t.Kind == "update" && (idx == 2 || idx == 3) {
		t.Leave = []string{"page_ok", "no_power_off"}
	} else if t.Kind == "update" && idx < 2 {
		t.Leave = []string{"page_ok"}
	}
}

// Fail marks the task failed with detail (redact secrets before calling).
func (t *Task) Fail(detail string, nextKey string) {
	now := time.Now().UTC().Format(time.RFC3339)
	t.State = "failed"
	t.EndedAt = &now
	for i := range t.Steps {
		if t.Steps[i].State == "current" {
			t.Steps[i].State = "failed"
		}
	}
	t.Error = &TaskError{
		Detail:  detail,
		Next:    &I18n{Key: nextKey, Params: map[string]any{}},
		LogPath: "/var/log/amastan/priv.log",
	}
}

// Done marks the task complete (only then may UI show 100%).
func (t *Task) Done() {
	now := time.Now().UTC().Format(time.RFC3339)
	t.State = "done"
	t.EndedAt = &now
	for i := range t.Steps {
		t.Steps[i].State = "done"
	}
	t.Leave = []string{"page_ok"}
	if t.Measure != nil && t.Measure.Total != nil {
		t.Measure.Done = *t.Measure.Total
	}
}
