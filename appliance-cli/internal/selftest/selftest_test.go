package selftest

import (
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDockerPsHealthyAndOneShots(t *testing.T) {
	out := "swg-project-sidecar-a-1\tUp 3 hours (healthy)\n" +
		"swg-project-mongo-rs-init-1\tExited (0) 3 hours ago\n" +
		"swg-project-haproxy-1\tUp 3 hours\n"
	c := ParseDockerPs(out)
	if c.Status != Pass {
		t.Fatalf("want pass, got %s: %s", c.Status, c.Detail)
	}
}

func TestDockerPsCatchesRestartLoopAndUnhealthy(t *testing.T) {
	out := "swg-project-saas-posture-worker-1\tRestarting (3) 25 seconds ago\n" +
		"swg-project-envoy-a-1\tUp 1 hour (unhealthy)\n" +
		"swg-project-sidecar-b-1\tExited (137) 2 minutes ago\n" +
		"swg-project-keycloak-init-1\tExited (1) 1 hour ago\n"
	c := ParseDockerPs(out)
	if c.Status != Fail {
		t.Fatalf("want fail, got %s", c.Status)
	}
	for _, want := range []string{"saas-posture-worker", "envoy-a-1 unhealthy", "sidecar-b-1 stopped", "keycloak-init-1 stopped"} {
		if !strings.Contains(c.Detail, want) {
			t.Errorf("detail missing %q: %s", want, c.Detail)
		}
	}
}

func TestSSFailsOnWildcardLanBind(t *testing.T) {
	out := "LISTEN 0 4096 192.168.122.79:80 0.0.0.0:*\n" +
		"LISTEN 0 4096 0.0.0.0:8080 0.0.0.0:*\n" +
		"LISTEN 0 4096 127.0.0.1:6379 0.0.0.0:*\n" +
		"LISTEN 0 4096 [::]:8010 [::]:*\n"
	c := ParseSS(out, "192.168.122.78", "192.168.122.79", "http")
	if c.Status != Fail || !strings.Contains(c.Detail, "Admin UI :8080") || !strings.Contains(c.Detail, "agent enrol :8010") {
		t.Fatalf("got %s: %s", c.Status, c.Detail)
	}
	if strings.Contains(c.Detail, "6379") {
		t.Errorf("loopback Redis must not be flagged: %s", c.Detail)
	}
}

func TestSSPassAndSSHWarn(t *testing.T) {
	mgmt, data := "192.168.122.78", "192.168.122.79"
	ok := "LISTEN 0 4096 " + data + ":80 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":8010 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":8443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":4443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + mgmt + ":22 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + mgmt + ":8080 0.0.0.0:*\n"
	if c := ParseSS(ok, mgmt, data, "http"); c.Status != Pass || c.Detail != "only expected plane listeners" {
		t.Fatalf("want pass, got %s %s", c.Status, c.Detail)
	}
	if c := ParseSS(ok+"LISTEN 0 128 0.0.0.0:22 0.0.0.0:*\n", mgmt, data, "http"); c.Status != Warn {
		t.Fatalf("ssh on every network should warn, got %s", c.Status)
	}
}

func TestSSHTTPSPassesMgmtAndData8443(t *testing.T) {
	mgmt, data := "192.168.122.78", "192.168.122.79"
	ok := "LISTEN 0 4096 " + data + ":80 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":8010 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":8443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":4443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + mgmt + ":8080 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + mgmt + ":8443 0.0.0.0:*\n"
	c := ParseSS(ok, mgmt, data, "https")
	if c.Status != Pass || c.Detail != "only expected plane listeners" {
		t.Fatalf("HTTPS mgmt/data :8443 want pass, got %s: %s", c.Status, c.Detail)
	}
}

func TestSSHTTPWarnsMgmt8443(t *testing.T) {
	mgmt, data := "192.168.122.78", "192.168.122.79"
	base := "LISTEN 0 4096 " + data + ":80 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":8443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + mgmt + ":8080 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + mgmt + ":8443 0.0.0.0:*\n"
	c := ParseSS(base, mgmt, data, "http")
	if c.Status != Warn || !strings.Contains(c.Detail, "management: data-plane service") {
		t.Fatalf("HTTP mgmt :8443 want warn, got %s: %s", c.Status, c.Detail)
	}
}

func TestAdminUIURLFollowsConfiguredScheme(t *testing.T) {
	for _, tc := range []struct {
		scheme string
		want   string
	}{
		{"http", "http://192.0.2.10:8080/"},
		{"https", "https://192.0.2.10:8443/"},
		{"", "http://192.0.2.10:8080/"},
	} {
		got, err := adminUIURL("192.0.2.10", tc.scheme)
		if err != nil || got != tc.want {
			t.Errorf("adminUIURL(%q): got %q, err=%v; want %q", tc.scheme, got, err, tc.want)
		}
	}
	if _, err := adminUIURL("192.0.2.10", "ftp"); err == nil {
		t.Fatal("invalid Admin UI scheme must be rejected")
	}
}

func TestSSWarnsUnknownWildcardPort(t *testing.T) {
	mgmt, data := "192.168.122.78", "192.168.122.79"
	base := "LISTEN 0 4096 " + data + ":80 0.0.0.0:*\nLISTEN 0 4096 " + mgmt + ":8080 0.0.0.0:*\n"
	c := ParseSS(base+"LISTEN 0 4096 0.0.0.0:5900 0.0.0.0:*\n", mgmt, data, "http")
	if c.Status != Warn || !strings.Contains(c.Detail, "unexpected listener on every network :5900") {
		t.Fatalf("got %s: %s", c.Status, c.Detail)
	}
}

func TestSSSkipsWhenPlaneIPsUnknown(t *testing.T) {
	mgmt, data := "192.168.122.78", "192.168.122.79"
	ok := "LISTEN 0 4096 " + data + ":80 0.0.0.0:*\nLISTEN 0 4096 " + mgmt + ":8080 0.0.0.0:*\n"
	c := ParseSS(ok, "", "", "http")
	if c.Status != Skip || !strings.Contains(c.Detail, "management/data IPs unknown — plane check not run") {
		t.Fatalf("got %s: %s", c.Status, c.Detail)
	}
	if c.Status == Pass {
		t.Fatal("must not PASS when plane IPs unknown")
	}
}

func TestSSWarnsListenerOnOtherAddress(t *testing.T) {
	mgmt, data := "192.168.122.78", "192.168.122.79"
	base := "LISTEN 0 4096 " + data + ":80 0.0.0.0:*\nLISTEN 0 4096 " + mgmt + ":8080 0.0.0.0:*\n"
	c := ParseSS(base+"LISTEN 0 4096 10.11.12.13:1234 0.0.0.0:*\n", mgmt, data, "http")
	if c.Status != Warn || !strings.Contains(c.Detail, "listener on other address 10.11.12.13:1234") {
		t.Fatalf("got %s: %s", c.Status, c.Detail)
	}
}

func TestSSIgnoresLoopbackStubResolver(t *testing.T) {
	mgmt, data := "192.168.122.78", "192.168.122.79"
	ok := "LISTEN 0 4096 " + data + ":80 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":8010 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":8443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":4443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + mgmt + ":22 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + mgmt + ":8080 0.0.0.0:*\n"
	out := ok +
		"LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:*\n" +
		"LISTEN 0 4096 127.0.0.54:53 0.0.0.0:*\n"
	c := ParseSS(out, mgmt, data, "http")
	if c.Status != Pass {
		t.Fatalf("loopback stub resolver must not warn: %s: %s", c.Status, c.Detail)
	}
}

func TestSSPassDetailOnlyWhenClean(t *testing.T) {
	mgmt, data := "192.168.122.78", "192.168.122.79"
	ok := "LISTEN 0 4096 " + data + ":80 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":8010 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":8443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + data + ":4443 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + mgmt + ":22 0.0.0.0:*\n" +
		"LISTEN 0 4096 " + mgmt + ":8080 0.0.0.0:*\n"
	c := ParseSS(ok, mgmt, data, "http")
	if c.Status != Pass || c.Detail != "only expected plane listeners" {
		t.Fatalf("got %s: %q", c.Status, c.Detail)
	}
}

func TestSSWarnsUnexpectedPlaneListeners(t *testing.T) {
	mgmt, data := "192.168.122.78", "192.168.122.79"
	base := "LISTEN 0 4096 " + data + ":80 0.0.0.0:*\nLISTEN 0 4096 " + mgmt + ":8080 0.0.0.0:*\n"
	c := ParseSS(base+"LISTEN 0 4096 "+data+":8080 0.0.0.0:*\n", mgmt, data, "http")
	if c.Status != Warn || !strings.Contains(c.Detail, "data: management-plane service Admin UI") {
		t.Fatalf("want data-plane Admin UI warn, got %s: %s", c.Status, c.Detail)
	}
	c = ParseSS(base+"LISTEN 0 4096 "+mgmt+":5900 0.0.0.0:*\n", mgmt, data, "http")
	if c.Status != Warn || !strings.Contains(c.Detail, "management: unexpected listener") {
		t.Fatalf("want unexpected mgmt listener warn, got %s: %s", c.Status, c.Detail)
	}
}

func TestReconcilePartialProbeOutput(t *testing.T) {
	partial := "log\n{\"version\":1,\"checks\":[{\"id\":\"ST-09\",\"title\":\"Licence valid\",\"status\":\"pass\",\"detail\":\"active\"}]}\n"
	cs := ParseProbe(partial, nil)
	if len(cs) != len(sidecarProbeCatalog) {
		t.Fatalf("want %d checks, got %d", len(sidecarProbeCatalog), len(cs))
	}
	missing := 0
	for _, c := range cs {
		if c.ID == "ST-09" {
			if c.Status != Pass {
				t.Fatalf("ST-09 should pass, got %s", c.Status)
			}
			continue
		}
		if c.Status != Fail || !strings.Contains(c.Detail, "missing from probe output") {
			t.Fatalf("%s: want fail-missing, got %s %q", c.ID, c.Status, c.Detail)
		}
		missing++
	}
	if missing != len(sidecarProbeCatalog)-1 {
		t.Fatalf("want %d reconciled missing, got %d", len(sidecarProbeCatalog)-1, missing)
	}
}

func TestDiskThresholds(t *testing.T) {
	for pct, want := range map[float64]string{50: Pass, 85: Warn, 95: Fail} {
		r := &Runner{DiskPaths: []string{"/"}, Statfs: func(string) (float64, error) { return pct, nil }}
		if c := r.Disk(); c.Status != want {
			t.Errorf("%v%%: want %s got %s", pct, want, c.Status)
		}
	}
	r := &Runner{DiskPaths: []string{"/x"}, Statfs: func(string) (float64, error) { return 0, errors.New("no") }}
	if c := r.Disk(); c.Status != Skip {
		t.Errorf("unreadable disk must be skip, got %s", c.Status)
	}
}

func TestProbeParsingAndFailureIsVisible(t *testing.T) {
	out := "some log line\n{\"version\":1,\"checks\":[{\"id\":\"ST-09\",\"title\":\"Licence valid\",\"status\":\"pass\",\"detail\":\"active\"}]}\n"
	cs := ParseProbe(out, nil)
	if len(cs) != len(sidecarProbeCatalog) {
		t.Fatalf("parse: want full catalog, got %+v", cs)
	}
	found := false
	for _, c := range cs {
		if c.ID == "ST-09" {
			found = true
			if c.Status != Pass {
				t.Fatalf("ST-09: %+v", c)
			}
		}
	}
	if !found {
		t.Fatalf("ST-09 missing from %+v", cs)
	}
	cs = ParseProbe("Error: No such container: swg-project-sidecar-a-1", errors.New("exit 1"))
	if len(cs) != 1 || cs[0].Status != Fail || !strings.Contains(cs[0].Detail, "No such container") {
		t.Fatalf("probe failure must be a visible fail: %+v", cs)
	}
}

func TestRuntimeEnvRoundTripWithRealWriter(t *testing.T) {
	lib, _ := filepath.Abs("../../../scripts/appliance/lib-runtime-env.sh")
	if _, err := os.Stat(lib); err != nil {
		t.Skip("lib-runtime-env.sh not found")
	}
	dir := t.TempDir()
	dest := filepath.Join(dir, "runtime.env")
	script := `set -e; source "` + lib + `"; ` +
		`MAIL_BOOTSTRAP_SMTP_FROM='Amastan Lab <alerts@x.dz>' MAIL_ENGINE_TOKEN='a$b c' SWG_MGMT_IP=192.168.122.78 SWG_DATA_IP=192.168.122.79 ADMIN_UI_SCHEME=https ` +
		`amastan_write_runtime_env lite "docker compose -p swg-project -f a.yml --profile appliance"`
	// W9-SEC1 R2: lib-runtime-env.sh honours AMASTAN_RUNTIME_ENV_FORCE only under the disposable-VM
	// marker (W9-1's gate): the writer runs under it.
	marker, _ := filepath.Abs("../../../tests/productization/with_disposable_marker.sh")
	cmd := exec.Command(marker, "bash", "-c", script)
	cmd.Env = append(os.Environ(), "AMASTAN_RUNTIME_ENV_FORCE="+dest, "ROOT="+dir)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Skipf("writer not runnable here: %v %s", err, out)
	}
	env, path := LoadRuntimeEnv([]string{dest})
	if path == "" {
		t.Fatal("runtime.env not read")
	}
	checks := map[string]string{
		"SWG_LAYOUT":               "lite",
		"SWG_COMPOSE_CMD":          "docker compose -p swg-project -f a.yml --profile appliance",
		"MAIL_BOOTSTRAP_SMTP_FROM": "Amastan Lab <alerts@x.dz>",
		"MAIL_ENGINE_TOKEN":        "a$b c",
		"SWG_DATA_IP":              "192.168.122.79",
		"ADMIN_UI_SCHEME":          "https",
	}
	for k, want := range checks {
		if env[k] != want {
			t.Errorf("%s: want %q got %q", k, want, env[k])
		}
	}
}

func TestSaveKeepsThirtyAndModes(t *testing.T) {
	dir := t.TempDir()
	base := time.Date(2026, 11, 3, 0, 0, 0, 0, time.UTC)
	for i := 0; i < 35; i++ {
		r := Report{Version: 1, StartedAt: base.Add(time.Duration(i) * time.Minute), Summary: map[string]int{}}
		if err := Save(dir, r); err != nil {
			t.Fatal(err)
		}
	}
	h, _ := filepath.Glob(filepath.Join(dir, "history", "*.json"))
	if len(h) != 30 {
		t.Fatalf("history: want 30 got %d", len(h))
	}
	st, err := os.Stat(filepath.Join(dir, "last.json"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("last.json mode: %v %v", st, err)
	}
}

func TestHumanTableIgnoresAmsCode(t *testing.T) {
	base := Report{
		Version:    1,
		Layout:     "lite",
		DurationMs: 12,
		Summary:    map[string]int{Fail: 1, Pass: 0, Warn: 0, Skip: 0},
		Checks: []Check{
			{ID: "ST-01", Title: "Stores", Status: Fail, Detail: "mongo down"},
		},
	}
	withCode := base
	withCode.Checks = []Check{
		{ID: "ST-01", Title: "Stores", Status: Fail, Detail: "mongo down", AmsCode: "AMS-7002"},
	}
	if Table(base) != Table(withCode) {
		t.Fatalf("Table() must not change when ams_code is set:\nbase:\n%s\nwith:\n%s", Table(base), Table(withCode))
	}
}

func TestCheckJSONRoundTripAmsCode(t *testing.T) {
	raw := `{"id":"ST-01","title":"t","status":"fail","detail":"d","ams_code":"AMS-7001"}`
	var c Check
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	if c.AmsCode != "AMS-7001" {
		t.Fatalf("got %q", c.AmsCode)
	}
	out, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(out), "AMS-7001") {
		t.Fatalf("marshal: %s", out)
	}
}

func TestSummaryLine(t *testing.T) {
	s := Summarize([]Check{{ID: "ST-02", Status: Pass}, {ID: "ST-01", Status: Warn}, {ID: "ST-03", Status: Skip}})
	if got := SummaryLine(s); got != "1 PASS · 1 WARN · 0 FAIL · 1 SKIP" {
		t.Fatalf("got %q", got)
	}
}

func TestOlderBoxPlaneFileFallback(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config", "dynamic"), 0o755); err != nil {
		t.Fatal(err)
	}
	body := "# Generated by rewrite-appliance-lan-ip.sh\nSWG_MGMT_IP=192.168.122.78\nSWG_DATA_IP=192.168.122.79\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "dynamic", "appliance-lan-ip.env"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	env, path := LoadRuntimeEnv(RuntimeEnvPaths(dir)[1:])
	if env["SWG_MGMT_IP"] != "192.168.122.78" || env["SWG_DATA_IP"] != "192.168.122.79" || !strings.HasSuffix(path, "appliance-lan-ip.env") {
		t.Fatalf("got %v from %s", env, path)
	}
}

// rc10 false alarms: Goblin's TURN port on the data address and goblin-turn-render
// (a one-shot that exits 0) were reported as problems.
func TestGoblinTurnIsExpected(t *testing.T) {
	mgmt, data := "10.0.2.15", "10.0.3.15"
	c := ParseSS("LISTEN 0 4096 "+data+":80 0.0.0.0:*\nLISTEN 0 4096 "+data+":3478 0.0.0.0:*\n", mgmt, data, "https")
	if strings.Contains(c.Detail, "3478") {
		t.Fatalf("TURN :3478 on the data address flagged: %s: %s", c.Status, c.Detail)
	}
	c = ParseDockerPs("goblin-turn-render\tExited (0) 3 minutes ago\namastan-community-sidecar-a-1\tUp 5 minutes (healthy)\n")
	if strings.Contains(c.Detail, "goblin-turn-render") {
		t.Fatalf("goblin-turn-render exit 0 flagged: %s: %s", c.Status, c.Detail)
	}
}
