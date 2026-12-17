package update

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/safefs"
	"golang.org/x/sys/unix"
)

// SidecarGID is the sidecar containers' group (docker-compose.yml sidecar-a `user: "10005:10005"`,
// sidecar/Dockerfile USER 10005). Host task records are root:SidecarGID 0640 in a root:SidecarGID
// 0750 directory, so sidecar-a reads them through its read-only /var/lib/amastan/tasks mount
// (compose/community/appliance-services.yml; W4-TASKS Tasks place) and no other host user can.
const SidecarGID = 10005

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

// NewRollbackTask builds the §5.2 rollback Long task skeleton. previousVersion is the version the
// kept slot records; "" (unreadable) titles the task task.title.rollbackUnknown instead of naming none.
func NewRollbackTask(startedBy string, imageTotal int64, previousVersion string) *Task {
	now := time.Now().UTC().Format(time.RFC3339)
	id := "t-" + randomID(6)
	totalImg := imageTotal
	title := I18n{Key: "task.title.rollback", Params: map[string]any{"previous_version": previousVersion}}
	if previousVersion == "" {
		title = I18n{Key: "task.title.rollbackUnknown", Params: map[string]any{}}
	}
	return &Task{
		ID:        id,
		Kind:      "rollback",
		Title:     title,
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

// WriteTask atomically writes /var/lib/amastan/tasks/<id>.json (0640, group SidecarGID). The
// directory is opened once (openTasksDir) and the record written and renamed through that fd:
// no step goes by path, so a swapped directory or link cannot redirect it.
func WriteTask(t *Task) error {
	if t == nil || t.ID == "" {
		return fmt.Errorf("update: empty task")
	}
	dfd, err := openTasksDir()
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	t.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	raw, err := json.MarshalIndent(t, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAt(dfd, t.ID+".json", raw, 0o640, SidecarGID)
}

// prepareTasksDir makes TasksDir ready (openTasksDir) and closes it.
func prepareTasksDir() error {
	fd, err := openTasksDir()
	if err != nil {
		return err
	}
	return unix.Close(fd)
}

// openTasksDir opens TasksDir as a real directory, made when missing: its parent is reached with
// no symlink in any component (safefs.OpenDirCreate) and the directory itself with
// openat(O_DIRECTORY|O_NOFOLLOW), so a link is refused. On the open fd it sets mode 0750 and, when
// run as root (amastan-priv), root:SidecarGID (Docker makes a missing bind-mount source root:root
// 0755; the first record fixes that). The caller closes the fd.
func openTasksDir() (int, error) {
	dir := TasksDir()
	pfd, err := safefs.OpenDirCreate(filepath.Dir(dir), 0o755)
	if err != nil {
		return -1, fmt.Errorf("update: tasks dir parent %s: %w", filepath.Dir(dir), err)
	}
	defer unix.Close(pfd)
	name := filepath.Base(dir)
	if err := unix.Mkdirat(pfd, name, 0o750); err != nil && !errors.Is(err, unix.EEXIST) {
		return -1, err
	}
	fd, err := unix.Openat(pfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, fmt.Errorf("update: %s is not a real directory: %w", dir, err)
	}
	if err := unix.Fchmod(fd, 0o750); err != nil {
		_ = unix.Close(fd)
		return -1, err
	}
	if os.Geteuid() == 0 {
		if err := unix.Fchown(fd, 0, SidecarGID); err != nil {
			_ = unix.Close(fd)
			return -1, err
		}
	}
	return fd, nil
}

// writeFileAt writes name in the directory dfd atomically, all through dfd: a new temp file
// (openat O_CREAT|O_EXCL|O_NOFOLLOW), mode (and root:gid as root, gid >= 0) set on its fd, fsync,
// then renameat over name. A failed write leaves no temp file.
func writeFileAt(dfd int, name string, raw []byte, mode uint32, gid int) (err error) {
	if !safefs.ValidName(name) {
		return fmt.Errorf("update: bad file name %q", name)
	}
	tmp := "." + name + "." + randomID(12) + ".tmp"
	fd, err := unix.Openat(dfd, tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	renamed := false
	defer func() {
		if !renamed {
			_ = unix.Unlinkat(dfd, tmp, 0)
		}
	}()
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		return err
	}
	if err := unix.Fchmod(fd, mode); err != nil {
		_ = f.Close()
		return err
	}
	if gid >= 0 && os.Geteuid() == 0 {
		if err := unix.Fchown(fd, 0, gid); err != nil {
			_ = f.Close()
			return err
		}
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := unix.Renameat(dfd, tmp, dfd, name); err != nil {
		return err
	}
	renamed = true
	_ = unix.Fsync(dfd)
	return nil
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

// FailOfferRollback marks the task failed and offers the rollback to the kept previous version:
// update.rollbackOffer {previous_version}, or update.rollbackOfferUnknown when the slot records no
// readable version (the offer never names an empty or guessed version).
func (t *Task) FailOfferRollback(detail, previousVersion string) {
	t.Fail(detail, "update.rollbackOffer")
	if previousVersion == "" {
		t.Error.Next = &I18n{Key: "update.rollbackOfferUnknown", Params: map[string]any{}}
		return
	}
	t.Error.Next.Params["previous_version"] = previousVersion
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
