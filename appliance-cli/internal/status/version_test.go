package status

import (
	"errors"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/buildinfo"
)

func versionDeps(policy string) Dependencies {
	return Dependencies{
		LoadRuntimeEnv: func(string) (map[string]string, string) { return nil, "" },
		Exec:           func(string, ...string) ([]byte, error) { return nil, errors.New("no docker") },
		ReadFile: func(path string) ([]byte, error) {
			if path == buildinfo.ImagePolicyPath && policy != "" {
				return []byte(policy), nil
			}
			return nil, errors.New("not found")
		},
		Statfs: func(string) (float64, error) { return 0, errors.New("no") },
		NumCPU: func() int { return 1 },
		Now:    time.Now,
	}
}

// B6.3: the image build writes /etc/amastan/image-policy with amastan_version
// (packaging/image/scripts/01-install-amastan-host.sh). The console showed
// "unavailable" because status never read it.
func TestVersionFromImagePolicy(t *testing.T) {
	old := buildinfo.Version
	buildinfo.Version = ""
	t.Cleanup(func() { buildinfo.Version = old })
	policy := "ssh_policy=breakglass\nimage_dev=false\namastan_version=r1-rc14\ngit_ref=abc123\n"
	rep := Collect("/project", "/state", versionDeps(policy))
	if rep.Version.Status != FieldOK || rep.Version.Value == nil || *rep.Version.Value != "r1-rc14" {
		t.Fatalf("version = %+v, want r1-rc14", rep.Version)
	}
}

func TestVersionLinkedIntoBinaryWins(t *testing.T) {
	old := buildinfo.Version
	buildinfo.Version = "r1-rc15"
	t.Cleanup(func() { buildinfo.Version = old })
	rep := Collect("/project", "/state", versionDeps("amastan_version=r1-rc14\n"))
	if rep.Version.Value == nil || *rep.Version.Value != "r1-rc15" {
		t.Fatalf("version = %+v, want the linked r1-rc15", rep.Version)
	}
}

func TestVersionUnknownStaysUnavailable(t *testing.T) {
	old := buildinfo.Version
	buildinfo.Version = ""
	t.Cleanup(func() { buildinfo.Version = old })
	rep := Collect("/project", "/state", versionDeps("amastan_version=unknown\n"))
	if rep.Version.Status != FieldUnavailable {
		t.Fatalf("version = %+v, want unavailable for amastan_version=unknown", rep.Version)
	}
}
