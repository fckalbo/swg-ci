package app

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

func TestDeployableBrowserID(t *testing.T) {
	id, err := deployableBrowserID("Chrome")
	if err != nil || id != "chrome" {
		t.Fatalf("chrome: %s %v", id, err)
	}
	if _, err := deployableBrowserID("opera"); err == nil {
		t.Fatal("opera must be rejected")
	}
	if _, err := deployableBrowserID("edge"); err == nil {
		t.Fatal("edge must be rejected")
	}
	if _, err := deployableBrowserID(""); err == nil {
		t.Fatal("empty must be rejected")
	}
}

func TestLoadSoftwareJobResumeFilter(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	if _, ok := loadSoftwareJob(); ok {
		t.Fatal("missing file")
	}
	persistSoftwareJob(ipc.SoftwareJob{ID: "firefox", Phase: "download", Percent: 10})
	job, ok := loadSoftwareJob()
	if !ok || job.ID != "firefox" || !inflightSoftwarePhase(job.Phase) {
		t.Fatalf("%+v ok=%v", job, ok)
	}
	persistSoftwareJob(ipc.SoftwareJob{ID: "firefox", Phase: "error"})
	job, ok = loadSoftwareJob()
	if !ok || inflightSoftwarePhase(job.Phase) {
		t.Fatal("error must not resume")
	}
}
