package agent

import (
	"net/http"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskusage"
)

const msgGrowBusy = "a grow is already running"

// growState is reported with the disk usage so Health can show a running or failed grow.
type growState struct {
	Running    bool   `json:"running"`
	Error      string `json:"error,omitempty"`
	FinishedAt string `json:"finished_at,omitempty"`
}

// diskUsage answers System › Health with the appliance's own volumes (W4-HW-d). The sidecar
// cannot measure them: its filesystem is its container overlay.
func (s *Server) diskUsage(w http.ResponseWriter, _ *http.Request) {
	if s.cfg.DiskUsage == nil {
		writeDetail(w, http.StatusServiceUnavailable, "disk usage unavailable")
		return
	}
	rep := s.cfg.DiskUsage()
	s.mu.Lock()
	g := growState{Running: s.growRunning, Error: s.growErr, FinishedAt: s.growDoneAt}
	s.mu.Unlock()
	writeJSON(w, http.StatusOK, struct {
		diskusage.Report
		Grow growState `json:"grow"`
	}{rep, g})
}

// growRoot starts "Use new disk space" (amastan-priv grow-root, the console verb) in the
// background, like the Admin UI name change: resize2fs on a large volume can outlast the
// socket's write timeout. One at a time; the result shows in GET /v1/disk/usage.
func (s *Server) growRoot(w http.ResponseWriter, _ *http.Request) {
	if s.cfg.GrowRoot == nil {
		writeDetail(w, http.StatusServiceUnavailable, "grow unavailable")
		return
	}
	s.mu.Lock()
	if s.growRunning {
		s.mu.Unlock()
		writeDetail(w, http.StatusConflict, msgGrowBusy)
		return
	}
	s.growRunning, s.growErr, s.growDoneAt = true, "", ""
	s.mu.Unlock()
	s.cfg.Logf("disk grow started")
	go s.runGrow()
	writeJSON(w, http.StatusAccepted, map[string]any{"accepted": true, "running": true})
}

func (s *Server) runGrow() {
	err := s.cfg.GrowRoot()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.growRunning = false
	s.growDoneAt = s.cfg.Now().UTC().Format(time.RFC3339)
	if err != nil {
		s.growErr = err.Error()
		s.cfg.Logf("disk grow failed: %v", err)
		return
	}
	s.cfg.Logf("disk grow done")
}
