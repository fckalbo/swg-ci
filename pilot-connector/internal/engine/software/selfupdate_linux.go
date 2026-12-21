//go:build linux

package software

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L6, parity row 17: update in place. The appliance offers a signed row for this agent
// (id amastan-agent, in software.available; Windows never installs from that list). The agent
// installs it only when it is newer than the running build (compareVersions, as Windows F-117),
// only over the pinned control plane, and only when the .deb's own Package and Version are the
// signed ones. apt-get runs in the transient unit amastan-agent-update, which outlives the
// service: the package's postinst restarts the service. Before apt-get runs the agent writes
// agent-update.json; the next start settles it (the new version runs, or the old one still does
// and says so). An install that fails leaves the old version running and says so.

// SelfPackage is the Debian package and the catalogue id of this agent on Linux.
const SelfPackage = "amastan-agent"

// UpdateRecordFile is the record of the last update, in the state directory (0600).
const UpdateRecordFile = "agent-update.json"

// UpdateRecord is the last agent update: installing, updated, failed or restart_pending.
type UpdateRecord struct {
	From       string `json:"from"`
	To         string `json:"to"`
	SHA256     string `json:"sha256,omitempty"`
	Phase      string `json:"phase"`
	Detail     string `json:"detail,omitempty"`
	StartedAt  string `json:"started_at,omitempty"`
	FinishedAt string `json:"finished_at,omitempty"`
}

func updateRecordPath() string { return filepath.Join(state.Dir(), UpdateRecordFile) }

// LoadUpdateRecord reads the last update record.
func LoadUpdateRecord() (UpdateRecord, bool) {
	raw, err := os.ReadFile(updateRecordPath())
	if err != nil {
		return UpdateRecord{}, false
	}
	var r UpdateRecord
	if json.Unmarshal(raw, &r) != nil || r.Phase == "" {
		return UpdateRecord{}, false
	}
	return r, true
}

func saveUpdateRecord(r UpdateRecord) error {
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	dir := state.Dir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".agent-update-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(raw); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), updateRecordPath())
}

// FindSelfUpdate returns the row for this agent in desired state (available, then browsers).
func FindSelfUpdate(d domain.DesiredState) (domain.SoftwareBrowser, bool) {
	for _, list := range [][]domain.SoftwareBrowser{d.Software.Available, d.Software.Browsers} {
		for _, row := range list {
			if strings.EqualFold(strings.TrimSpace(row.ID), SelfPackage) {
				return row, true
			}
		}
	}
	return domain.SoftwareBrowser{}, false
}

// SelfUpdateCodes are the codes of the last self-update attempt, for the ack and heartbeat.
func (e *DebEnforcer) SelfUpdateCodes() []string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]string(nil), e.selfCodes...)
}

func (e *DebEnforcer) setSelfResult(err error) error {
	var codes []string
	var ref *pin.Refusal
	if errors.As(err, &ref) {
		codes = []string{ref.Code}
	}
	e.mu.Lock()
	e.selfCodes = codes
	e.mu.Unlock()
	return err
}

// SelfUpdateTick is one look at desired state: no row clears the status; a row is acted on.
func (e *DebEnforcer) SelfUpdateTick(ctx context.Context, d domain.DesiredState, token func(context.Context) (string, error)) {
	row, ok := FindSelfUpdate(d)
	if !ok {
		e.setSelfResult(nil)
		return
	}
	tok, err := token(ctx)
	if err != nil || tok == "" {
		return
	}
	if err := e.UpdateSelf(ctx, row, tok); err != nil && ctx.Err() == nil {
		log.Printf("swg-agent agent update: %v", err)
	}
}

// UpdateSelf installs a newer signed agent package. nil: nothing to do (same version).
func (e *DebEnforcer) UpdateSelf(ctx context.Context, pkg domain.SoftwareBrowser, deviceToken string) error {
	id := SelfPackage
	pkg.ID = strings.ToLower(strings.TrimSpace(pkg.ID))
	if pkg.ID != SelfPackage {
		return e.setSelfResult(refusal(pkg.ID, "not_this_agent", "not an amastan-agent package"))
	}
	if strings.TrimSpace(pkg.URL) == "" || strings.TrimSpace(pkg.SHA256) == "" {
		return e.setSelfResult(refusal(id, "incomplete_entry", "package entry without url or sha256"))
	}
	if err := e.verify(pkg); err != nil {
		return e.setSelfResult(err)
	}
	running := strings.TrimSpace(RunningVersion())
	want := strings.TrimSpace(pkg.Version)
	cmp, err := compareVersions(want, running)
	if err != nil || running == "" || want == "" {
		return e.setSelfResult(refusal(id, "version_unreadable", fmt.Sprintf("cannot compare agent versions %q and %q", running, want)))
	}
	if cmp < 0 {
		return e.setSelfResult(refusal(id, "downgrade", fmt.Sprintf("refusing agent downgrade from %s to %s", running, want)))
	}
	if cmp == 0 {
		return e.setSelfResult(nil)
	}
	sum := strings.ToLower(strings.TrimSpace(pkg.SHA256))
	e.mu.Lock()
	prev := e.failed[sum]
	e.mu.Unlock()
	if prev != nil {
		return e.setSelfResult(prev) // not retried in a loop by this process
	}

	path, err := e.fetch(ctx, id, pkg, deviceToken, true)
	if err != nil {
		return e.setSelfResult(err)
	}
	defer os.Remove(path)
	_, debVersion, err := e.checkDeb(ctx, id, path, []string{SelfPackage})
	if err != nil {
		return e.setSelfResult(err)
	}
	if debVersion != want {
		_ = os.Remove(path)
		return e.setSelfResult(refusal(id, "version_mismatch", fmt.Sprintf("the .deb is version %q, the signed row says %q", debVersion, want)))
	}
	if err := e.verify(pkg); err != nil {
		return e.setSelfResult(err)
	}
	rec := UpdateRecord{From: running, To: want, SHA256: sum, Phase: "installing", StartedAt: e.now()}
	if err := saveUpdateRecord(rec); err != nil {
		return e.setSelfResult(refusal(id, "update_failed", "cannot write the update record: "+err.Error()))
	}
	log.Printf("swg-agent agent update %s -> %s: installing (unit amastan-agent-update)", running, want)
	out, aptErr := e.apt(ctx, "amastan-agent-update", "update to "+want, path)
	if isCtxErr(ctx, aptErr) {
		// The service is being stopped (the package's postinst restarts it): the next start
		// settles the record.
		return ctx.Err()
	}
	st, installed := e.dpkgStatus(ctx, SelfPackage)
	rec.FinishedAt = e.now()
	var result error
	switch {
	case aptErr == nil && strings.HasPrefix(st, "ii") && installed == want:
		rec.Phase = "restart_pending"
		rec.Detail = fmt.Sprintf("%s is installed but the service was not restarted; %s is still running", want, running)
		result = refusal(id, "restart_pending", rec.Detail)
	default:
		rec.Phase = "failed"
		why := "apt-get reported success"
		if aptErr != nil {
			why = fmt.Sprintf("apt-get: %v %s", aptErr, tail(out))
		}
		rec.Detail = fmt.Sprintf("update to %s failed (%s; see journalctl -u amastan-agent-update): %s is still running", want, why, running)
		result = refusal(id, "update_failed", rec.Detail)
		e.mu.Lock()
		if e.failed == nil {
			e.failed = map[string]error{}
		}
		e.failed[sum] = result
		e.mu.Unlock()
	}
	_ = saveUpdateRecord(rec)
	return e.setSelfResult(result)
}

// CheckPendingUpdate settles an update the previous run started: the version now running tells
// whether it took. Called once at service start.
func (e *DebEnforcer) CheckPendingUpdate() UpdateRecord {
	rec, ok := LoadUpdateRecord()
	if !ok {
		return UpdateRecord{}
	}
	if rec.Phase != "installing" && rec.Phase != "restart_pending" {
		if rec.Phase == "failed" {
			e.setSelfResult(refusal(SelfPackage, "update_failed", rec.Detail))
		}
		return rec
	}
	running := strings.TrimSpace(RunningVersion())
	rec.FinishedAt = e.now()
	if cmp, err := compareVersions(running, rec.To); err == nil && cmp == 0 {
		rec.Phase = "updated"
		rec.Detail = fmt.Sprintf("updated from %s to %s", rec.From, rec.To)
		e.setSelfResult(nil)
		log.Printf("swg-agent agent update: %s", rec.Detail)
	} else {
		rec.Phase = "failed"
		rec.Detail = fmt.Sprintf("update to %s did not complete: %s is still running", rec.To, running)
		e.setSelfResult(refusal(SelfPackage, "update_failed", rec.Detail))
		log.Printf("swg-agent agent update: %s", rec.Detail)
	}
	_ = saveUpdateRecord(rec)
	return rec
}

func (e *DebEnforcer) now() string {
	now := time.Now
	if e.Host.Now != nil {
		now = e.Host.Now
	}
	return now().UTC().Format(time.RFC3339)
}
