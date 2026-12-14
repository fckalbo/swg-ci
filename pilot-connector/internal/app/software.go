package app

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// SoftwareSnapshot lists appliance-cached packages and what this PC has installed.
func (a *App) SoftwareSnapshot(ctx context.Context) (ipc.SoftwareBody, error) {
	out := ipc.SoftwareBody{
		Available: []ipc.SoftwareRow{},
		Assigned:  []ipc.SoftwareRow{},
		Installed: []ipc.SoftwareRow{},
	}
	id, err := a.Store.Load(ctx)
	if err != nil {
		return out, err
	}
	pol := a.policyClient()
	if pol == nil || id.DeviceToken == "" {
		return out, fmt.Errorf("not enrolled")
	}
	desired, err := pol.FetchDesiredState(ctx, id.DeviceToken)
	if err != nil {
		return out, err
	}
	for _, row := range desired.Software.Available {
		out.Available = append(out.Available, ipc.SoftwareRow{
			ID: row.ID, Version: row.Version, SHA256: row.SHA256, URL: row.URL,
		})
	}
	for _, row := range desired.Software.Browsers {
		out.Assigned = append(out.Assigned, ipc.SoftwareRow{
			ID: row.ID, Version: row.Version, SHA256: row.SHA256, URL: row.URL,
		})
	}
	if a.Reconciler != nil && a.Reconciler.Software != nil {
		installed, err := a.Reconciler.Software.ObserveInstalled(ctx)
		if err == nil {
			for _, row := range installed {
				out.Installed = append(out.Installed, ipc.SoftwareRow{ID: row.ID, Version: row.Version})
			}
		}
	}
	return out, nil
}

func deployableBrowserID(raw string) (string, error) {
	id := strings.ToLower(strings.TrimSpace(raw))
	switch id {
	case "chrome", "firefox", "brave":
		return id, nil
	default:
		return "", fmt.Errorf("unknown or non-deployable browser %q", raw)
	}
}

// StartSoftwareInstall queues an appliance MSI job and returns immediately.
func (a *App) StartSoftwareInstall(browserID string) error {
	id, err := deployableBrowserID(browserID)
	if err != nil {
		return err
	}
	a.jobMu.Lock()
	phase := a.job.Phase
	running := phase == "queued" || phase == "download" || phase == "verify" || phase == "install"
	if running {
		cur := a.job.ID
		a.jobMu.Unlock()
		return fmt.Errorf("install already running for %s", cur)
	}
	a.job = ipc.SoftwareJob{ID: id, Phase: "queued", Percent: 0}
	a.jobMu.Unlock()
	a.broadcastJob()
	go func() {
		if err := a.InstallSoftware(context.Background(), id); err != nil {
			a.setJobError(id, err.Error())
			return
		}
		a.finishJob(id)
	}()
	return nil
}

// SoftwareJob is the dashboard poll payload.
func (a *App) SoftwareJob() ipc.SoftwareJob {
	a.jobMu.Lock()
	defer a.jobMu.Unlock()
	return a.job
}

// InstallSoftware requests a cached package, downloads it with percent, then msiexec.
func (a *App) InstallSoftware(ctx context.Context, browserID string) error {
	id, err := deployableBrowserID(browserID)
	if err != nil {
		return err
	}
	ident, err := a.Store.Load(ctx)
	if err != nil {
		return err
	}
	live := a.liveClient()
	if live == nil || ident.DeviceToken == "" {
		return fmt.Errorf("not enrolled")
	}
	a.setJob(ipc.SoftwareJob{ID: id, Phase: "queued", Percent: 0})
	if err := live.RequestSoftware(ctx, ident.DeviceToken, id); err != nil {
		return err
	}
	desired, err := live.FetchDesiredState(ctx, ident.DeviceToken)
	if err != nil {
		return err
	}
	pkg := softwarePackage(desired, id)
	if pkg.URL == "" || pkg.SHA256 == "" {
		return fmt.Errorf("package %s is not ready on the appliance", id)
	}
	if a.Reconciler == nil || a.Reconciler.Software == nil {
		return fmt.Errorf("software enforcer not configured")
	}
	if err := a.Reconciler.Software.Install(ctx, pkg, ident.DeviceToken); err != nil {
		return err
	}
	return nil
}

func softwarePackage(desired domain.DesiredState, id string) domain.SoftwareBrowser {
	for _, row := range desired.Software.Browsers {
		if strings.EqualFold(row.ID, id) {
			return row
		}
	}
	for _, row := range desired.Software.Available {
		if strings.EqualFold(row.ID, id) {
			return row
		}
	}
	return domain.SoftwareBrowser{}
}

func (a *App) onDownloadProgress(bytes, total int64) {
	percent := 0
	if total > 0 {
		percent = int((bytes * 100) / total)
		if percent > 99 {
			percent = 99
		}
	}
	a.jobMu.Lock()
	id := a.job.ID
	a.job.Phase = "download"
	a.job.Bytes = bytes
	a.job.Total = total
	a.job.Percent = percent
	job := a.job
	a.jobMu.Unlock()
	if id != "" {
		a.broadcastJobLocked(job)
	}
}

func (a *App) onSoftwareProgress(phase string, percent int, bytes, total int64) {
	a.jobMu.Lock()
	if a.job.ID == "" {
		a.jobMu.Unlock()
		return
	}
	if phase != "" {
		a.job.Phase = phase
	}
	if percent > a.job.Percent {
		a.job.Percent = percent
	}
	if bytes > 0 {
		a.job.Bytes = bytes
	}
	if total > 0 {
		a.job.Total = total
	}
	job := a.job
	a.jobMu.Unlock()
	a.broadcastJobLocked(job)
}

func (a *App) setJob(job ipc.SoftwareJob) {
	a.jobMu.Lock()
	a.job = job
	a.jobMu.Unlock()
	a.broadcastJob()
}

func softwareJobPath() string {
	return filepath.Join(state.Dir(), "software-job.json")
}

func loadSoftwareJob() (ipc.SoftwareJob, bool) {
	raw, err := os.ReadFile(softwareJobPath())
	if err != nil {
		return ipc.SoftwareJob{}, false
	}
	var job ipc.SoftwareJob
	if json.Unmarshal(raw, &job) != nil || job.ID == "" {
		return ipc.SoftwareJob{}, false
	}
	return job, true
}

func inflightSoftwarePhase(phase string) bool {
	switch phase {
	case "queued", "download", "verify", "install":
		return true
	default:
		return false
	}
}

func persistSoftwareJob(job ipc.SoftwareJob) {
	dir := state.Dir()
	if dir == "" {
		return
	}
	_ = os.MkdirAll(dir, 0o700)
	raw, err := json.Marshal(job)
	if err != nil {
		return
	}
	_ = os.WriteFile(softwareJobPath(), raw, 0o600)
}

func (a *App) setJobError(id, msg string) {
	a.setJob(ipc.SoftwareJob{ID: id, Phase: "error", Error: msg})
}

func (a *App) finishJob(id string) {
	ver := ""
	if a.Reconciler != nil && a.Reconciler.Software != nil {
		installed, err := a.Reconciler.Software.ObserveInstalled(context.Background())
		if err == nil {
			for _, row := range installed {
				if strings.EqualFold(row.ID, id) {
					ver = row.Version
					break
				}
			}
		}
	}
	phase := "done"
	if ver == "" {
		phase = "error"
	}
	errMsg := ""
	if ver == "" {
		errMsg = "msiexec finished but the browser is not in Apps and features yet"
	}
	a.setJob(ipc.SoftwareJob{ID: id, Phase: phase, Percent: 100, Version: ver, Error: errMsg})
}

func (a *App) broadcastJob() {
	a.jobMu.Lock()
	job := a.job
	a.jobMu.Unlock()
	a.broadcastJobLocked(job)
}

func (a *App) broadcastJobLocked(job ipc.SoftwareJob) {
	persistSoftwareJob(job)
	if a.IPC == nil {
		return
	}
	body, _ := json.Marshal(job)
	a.IPC.Broadcast(ipc.Message{Type: ipc.TypeSoftwareProgress, Body: body})
}

func (a *App) policyClient() ports.PolicyClient {
	if a == nil || a.Clients == nil {
		return nil
	}
	return a.Clients.Get()
}

func (a *App) liveClient() *controlplane.Client {
	if a == nil || a.Clients == nil {
		return nil
	}
	return a.Clients.Live()
}

func softwareRowsJSON(body ipc.SoftwareBody) []byte {
	raw, _ := json.Marshal(body)
	return raw
}
