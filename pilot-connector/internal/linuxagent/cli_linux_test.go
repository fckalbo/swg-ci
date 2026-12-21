//go:build linux

package linuxagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/installmanifest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L1: the rest of the Linux command (`amastan-agent`): uninstall (run by the package's
// prerm), status, run (the systemd unit's ExecStart), usage.

type nopSys struct{ calls []string }

func (s *nopSys) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	s.calls = append(s.calls, name+" "+strings.Join(args, " "))
	return nil, nil
}

func TestUninstallUndoesTheManifestKeepsTheStateAndPrintsTheLists(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "amastan-agent")
	t.Setenv("PILOT_STATE_DIR", dir)
	identity.ClearProtectorsForTest()
	if err := identity.NewStore().Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: "tok-1", Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(t.TempDir(), "amastan.json")
	if err := os.WriteFile(policy, []byte(`{"ProxyMode":"fixed_servers"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte(`{"ProxyMode":"fixed_servers"}`))
	if err := installmanifest.Record(installmanifest.Dir(), installmanifest.Entry{
		Owner: "network", Kind: installmanifest.KindFile, Path: policy, SHA256: hex.EncodeToString(s[:]),
	}); err != nil {
		t.Fatal(err)
	}
	sys := &nopSys{}
	old := uninstallSystem
	t.Cleanup(func() { uninstallSystem = old })
	uninstallSystem = sys
	useAreas(t) // only the install manifest here

	code, out := run(t, "", "uninstall")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if _, err := os.Lstat(policy); !os.IsNotExist(err) {
		t.Fatal("the agent's policy file is still there")
	}
	removed := strings.Index(out, "Removed:\n")
	left := strings.Index(out, "Left on this PC:\n")
	if removed < 0 || left < removed || !strings.Contains(out[removed:left], policy) {
		t.Fatalf("Removed must list %s:\n%s", policy, out)
	}
	if !strings.Contains(out[left:], dir+" (enrolment state and device token; apt purge removes it)") {
		t.Fatalf("Left must list the kept state:\n%s", out)
	}
	if _, err := os.Stat(state.Path()); err != nil {
		t.Fatal("uninstall must keep the enrolment state (apt remove keeps it, like Windows without -PurgeState)")
	}
	if _, err := os.Lstat(filepath.Join(dir, IncompleteMarker)); !os.IsNotExist(err) {
		t.Fatal("a complete uninstall must not mark the state as incomplete")
	}
}

// useAreas replaces the registered area undos for one test.
func useAreas(t *testing.T, list ...namedArea) {
	t.Helper()
	areas.Lock()
	old := areas.list
	areas.list = list
	areas.Unlock()
	t.Cleanup(func() { areas.Lock(); areas.list = old; areas.Unlock() })
}

// The trust (L3) and network (L2) areas keep their own ledgers in the state directory; uninstall
// runs each area's undo in registration order (trust, then network, at the merge), before the
// install manifest, and prints one set of lists.
func TestUninstallRunsEveryAreaAndPrintsOneSetOfLists(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "amastan-agent")
	t.Setenv("PILOT_STATE_DIR", dir)
	var order []string
	useAreas(t,
		namedArea{"trust", func(context.Context) (installmanifest.Report, error) {
			order = append(order, "trust")
			return installmanifest.Report{Removed: []string{"/usr/local/share/ca-certificates/amastan-ca-1.crt"}, Failed: []string{"nss alice: certutil missing"}}, errors.New("purge incomplete")
		}},
		namedArea{"network", func(context.Context) (installmanifest.Report, error) {
			order = append(order, "network")
			return installmanifest.Report{Removed: []string{"/etc/apt/apt.conf.d/99zz-amastan-proxy"}, Left: []string{"/etc/environment: http_proxy (not the agent's)"}}, nil
		}},
	)
	old := uninstallSystem
	t.Cleanup(func() { uninstallSystem = old })
	uninstallSystem = &nopSys{}

	code, out := run(t, "", "uninstall")
	if code != 1 {
		t.Fatalf("an area that could not remove everything: exit %d, want 1:\n%s", code, out)
	}
	if strings.Join(order, ",") != "trust,network" {
		t.Fatalf("areas ran %v", order)
	}
	removed, left, failed := strings.Index(out, "Removed:\n"), strings.Index(out, "Left on this PC:\n"), strings.Index(out, "Could not remove:\n")
	if removed < 0 || left < removed || failed < left {
		t.Fatalf("lists:\n%s", out)
	}
	if !strings.Contains(out[removed:left], "99zz-amastan-proxy") || !strings.Contains(out[removed:left], "amastan-ca-1.crt") {
		t.Fatalf("Removed must carry every area's list:\n%s", out)
	}
	if !strings.Contains(out[left:failed], "http_proxy (not the agent's)") {
		t.Fatalf("Left must carry the areas' lists:\n%s", out)
	}
	if !strings.Contains(out[failed:], "certutil missing") || !strings.Contains(out[failed:], "trust: purge incomplete") {
		t.Fatalf("Could not remove must name the area and its error:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, IncompleteMarker)); err != nil {
		t.Fatal("an incomplete uninstall must mark the state so that apt purge keeps the ledgers")
	}
}

func TestUninstallExitsOneWhenSomethingCouldNotBeRemoved(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", filepath.Join(t.TempDir(), "amastan-agent"))
	if err := installmanifest.Record(installmanifest.Dir(), installmanifest.Entry{
		Owner: "network", Kind: installmanifest.KindNftTable, Path: "inet amastan_agent",
	}); err != nil {
		t.Fatal(err)
	}
	old := uninstallSystem
	t.Cleanup(func() { uninstallSystem = old })
	uninstallSystem = failSys{}
	useAreas(t)
	code, out := run(t, "", "uninstall")
	if code != 1 || !strings.Contains(out, "Could not remove:") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

type failSys struct{}

func (failSys) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	if len(args) > 0 && args[0] == "delete" {
		return []byte("Error: Operation not permitted"), os.ErrPermission
	}
	return nil, nil
}

func TestStatusSaysNotEnrolled(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", filepath.Join(t.TempDir(), "amastan-agent"))
	old := socketPath
	t.Cleanup(func() { socketPath = old })
	socketPath = filepath.Join(t.TempDir(), "none.sock")
	code, out := run(t, "", "status")
	if code != 0 || !strings.Contains(out, "not enrolled") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestStatusNamesTheTokenProtector(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", filepath.Join(t.TempDir(), "amastan-agent"))
	identity.ClearProtectorsForTest()
	if err := identity.NewStore().Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: "tok-1", Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	old := socketPath
	t.Cleanup(func() { socketPath = old })
	socketPath = filepath.Join(t.TempDir(), "none.sock")
	code, out := run(t, "", "status")
	if code != 0 || !strings.Contains(out, "device_id: dev-1") || !strings.Contains(out, "token protected by:") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	if strings.Contains(out, "tok-1") {
		t.Fatalf("status printed the token:\n%s", out)
	}
	if !strings.Contains(out, "service: not reachable") {
		t.Fatalf("with no socket the status must say the service is not reachable:\n%s", out)
	}
}

func TestRunRefusesAStateDirThatIsASymlink(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	if err := os.Mkdir(real, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "amastan-agent")
	if err := os.Symlink(real, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PILOT_STATE_DIR", link)
	code, out := run(t, "", "run")
	if code == 0 || !strings.Contains(out, "symlink") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
}

func TestUsageAndUnknownCommand(t *testing.T) {
	code, out := run(t, "")
	if code != 2 || !strings.Contains(out, "enroll --server") || !strings.Contains(out, "--code-file") {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	code, _ = run(t, "", "frobnicate")
	if code != 2 {
		t.Fatalf("unknown command exit %d", code)
	}
}
