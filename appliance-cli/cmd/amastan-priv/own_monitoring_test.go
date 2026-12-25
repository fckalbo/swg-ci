package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

// W9-6 ruling Q1 (built images): amastan-priv own-monitoring on|off, run by amastan-agent. The module
// resolver (scripts/appliance/resolve_modules.py) decides what stops or starts from runtime.env
// (SWG_LAYOUT, SWG_MODULES_ENABLED) and the switch; exit 3 is the Q3 refusal. Under a test live root
// testOwnMonitoring stands in for python3 and docker.

const ownSet = `["cadvisor","grafana_ha","loki","loki-init","otel-collector","promtail","tempo"]`

type ownCall struct {
	bin  string
	argv []string
	env  []string
}

type ownBox struct {
	root, dotenv string
	calls        []ownCall
	plan         string // resolver stdout
	planExit     int
	dockerExit   int
}

func newOwnBox(t *testing.T, runtime string) *ownBox {
	t.Helper()
	root := livePrivTestRoot(t)
	b := &ownBox{root: root}
	for _, d := range []string{"etc/amastan", "opt/amastan"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "opt/amastan/docker-compose.yml"), []byte("services: {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	b.dotenv = filepath.Join(root, "opt/amastan/.env")
	if err := os.WriteFile(b.dotenv, []byte("REDIS_PASSWORD='keep-me'\nSWG_OWN_MONITORING='0'\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc/amastan/runtime.env"), []byte(runtime), 0o600); err != nil {
		t.Fatal(err)
	}
	testOwnMonitoring = func(bin string, argv, env []string) ([]byte, []byte, int) {
		b.calls = append(b.calls, ownCall{bin: bin, argv: append([]string{}, argv...), env: append([]string{}, env...)})
		if bin == binPython3 {
			if b.planExit != 0 {
				return nil, []byte("ERROR: use my monitoring: SWG_OWN_MONITORING=1 is on and --modules names obs_full\n"), b.planExit
			}
			return []byte(b.plan), nil, 0
		}
		return nil, []byte("docker said no\n"), b.dockerExit
	}
	t.Cleanup(func() { testOwnMonitoring = nil })
	return b
}

const haRuntime = "SWG_LAYOUT='ha'\nSWG_COMPOSE_CMD='docker compose -p amastan -f docker-compose.yml'\n"

func ownPlan(on, obsOn bool, stops string) string {
	return `{"enabled":{"core":true,"obs_full":` + boolJSON(obsOn) + `},` +
		`"meta":{"obs_full":{"compose_profile":"mod-obs_full","services":` + ownSet + `}},` +
		`"own_monitoring":{"on":` + boolJSON(on) + `,"source":"env","stops":` + stops + `}}`
}

func boolJSON(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

func (b *ownBox) docker() [][]string {
	var out [][]string
	for _, c := range b.calls {
		if c.bin == binDocker {
			out = append(out, c.argv)
		}
	}
	return out
}

func replyOf(t *testing.T, out *bytes.Buffer) map[string]any {
	t.Helper()
	var r map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &r); err != nil {
		t.Fatalf("stdout is not one JSON reply: %q", out.String())
	}
	return r
}

func TestOwnMonitoringOnStopsTheResolvedSetAndSavesTheSwitch(t *testing.T) {
	b := newOwnBox(t, haRuntime+"SWG_MODULES_ENABLED='core,dlp'\n")
	b.plan = ownPlan(true, false, ownSet)
	var out bytes.Buffer
	if err := liveOwnMonitoring("on", &out); err != nil {
		t.Fatal(err)
	}
	py := b.calls[0]
	wantArgv := []string{"-I", filepath.Join(b.root, "opt/amastan/scripts/appliance/resolve_modules.py"),
		"--layout", "ha", "--modules", "core,dlp", "--stack-env", b.dotenv, "--format", "json"}
	if py.bin != binPython3 || strings.Join(py.argv, " ") != strings.Join(wantArgv, " ") {
		t.Fatalf("resolver call %s %v, want %v", py.bin, py.argv, wantArgv)
	}
	if !ownContains(py.env, "SWG_OWN_MONITORING=1") {
		t.Fatalf("resolver env %v lacks SWG_OWN_MONITORING=1", py.env)
	}
	d := b.docker()
	if len(d) != 2 {
		t.Fatalf("docker calls %v, want stop then rm -f", d)
	}
	base := "compose -p amastan -f docker-compose.yml --profile mod-obs_full "
	set := "cadvisor grafana_ha loki loki-init otel-collector promtail tempo"
	if strings.Join(d[0], " ") != base+"stop "+set || strings.Join(d[1], " ") != base+"rm -f "+set {
		t.Fatalf("docker calls:\n%v\n%v", d[0], d[1])
	}
	if got := readEnv(t, b.dotenv); got["SWG_OWN_MONITORING"] != "1" || got["REDIS_PASSWORD"] != "keep-me" {
		t.Fatalf(".env after on: %v", got)
	}
	r := replyOf(t, &out)
	if r["state"] != "on" || len(r["stopped"].([]any)) != 7 || len(r["started"].([]any)) != 0 {
		t.Fatalf("reply %v", r)
	}
}

func TestOwnMonitoringOffStartsTheSetOnlyWhenTheModuleRuns(t *testing.T) {
	for _, obsOn := range []bool{true, false} {
		b := newOwnBox(t, haRuntime)
		b.plan = ownPlan(false, obsOn, "[]")
		var out bytes.Buffer
		if err := liveOwnMonitoring("off", &out); err != nil {
			t.Fatal(err)
		}
		if !ownContains(b.calls[0].env, "SWG_OWN_MONITORING=0") {
			t.Fatalf("resolver env %v lacks SWG_OWN_MONITORING=0", b.calls[0].env)
		}
		d := b.docker()
		r := replyOf(t, &out)
		if obsOn {
			if len(d) != 1 || strings.Join(d[0][5:9], " ") != "--profile mod-obs_full up -d" || d[0][9] != "--no-deps" {
				t.Fatalf("docker calls %v, want one up -d --no-deps", d)
			}
			if len(r["started"].([]any)) != 7 {
				t.Fatalf("reply %v", r)
			}
		} else if len(d) != 0 || len(r["started"].([]any)) != 0 {
			t.Fatalf("module off: docker %v reply %v, want nothing started", d, r)
		}
		if got := readEnv(t, b.dotenv); got["SWG_OWN_MONITORING"] != "0" {
			t.Fatalf(".env after off: %v", got)
		}
	}
}

func TestOwnMonitoringNothingToStopStillSavesTheSwitch(t *testing.T) {
	b := newOwnBox(t, "SWG_LAYOUT='lite'\nSWG_COMPOSE_CMD='docker compose -p amastan-community -f docker-compose.yml'\n")
	b.plan = ownPlan(true, false, "[]")
	var out bytes.Buffer
	if err := liveOwnMonitoring("on", &out); err != nil {
		t.Fatal(err)
	}
	if d := b.docker(); len(d) != 0 {
		t.Fatalf("docker calls %v on an edition without the set", d)
	}
	if got := readEnv(t, b.dotenv); got["SWG_OWN_MONITORING"] != "1" {
		t.Fatalf(".env: %v", got)
	}
	if r := replyOf(t, &out); r["state"] != "on" || len(r["stopped"].([]any)) != 0 {
		t.Fatalf("reply %v", r)
	}
}

func TestOwnMonitoringQ3RefusalChangesNothing(t *testing.T) {
	b := newOwnBox(t, haRuntime+"SWG_MODULES_ENABLED='core,obs_full'\n")
	b.planExit = 3
	before, _ := os.ReadFile(b.dotenv)
	var out bytes.Buffer
	err := liveOwnMonitoring("on", &out)
	if err == nil || !strings.HasPrefix(err.Error(), priv.OwnMonitoringRefused) {
		t.Fatalf("err %v, want the %q refusal", err, priv.OwnMonitoringRefused)
	}
	if !strings.Contains(err.Error(), "SWG_OWN_MONITORING=1") || !strings.Contains(err.Error(), "--modules") {
		t.Fatalf("refusal %q does not carry the resolver's words", err)
	}
	if d := b.docker(); len(d) != 0 {
		t.Fatalf("docker ran after a refusal: %v", d)
	}
	if after, _ := os.ReadFile(b.dotenv); !bytes.Equal(before, after) {
		t.Fatalf(".env changed after a refusal:\n%s", after)
	}
	if out.Len() != 0 {
		t.Fatalf("stdout after a refusal: %q", out.String())
	}
}

func TestOwnMonitoringFailuresSaveNothing(t *testing.T) {
	cases := map[string]func(b *ownBox){
		"resolver error":   func(b *ownBox) { b.planExit = 2 },
		"not json":         func(b *ownBox) { b.plan = "OK" },
		"old resolver":     func(b *ownBox) { b.plan = `{"enabled":{"obs_full":true},"meta":{}}` },
		"switch not read":  func(b *ownBox) { b.plan = ownPlan(false, false, "[]") },
		"never service":    func(b *ownBox) { b.plan = ownPlan(true, false, `["loki","prometheus_ha"]`) },
		"bad service name": func(b *ownBox) { b.plan = ownPlan(true, false, `["loki;id"]`) },
		"docker fails":     func(b *ownBox) { b.plan = ownPlan(true, false, ownSet); b.dockerExit = 1 },
	}
	for name, setup := range cases {
		b := newOwnBox(t, haRuntime)
		setup(b)
		before, _ := os.ReadFile(b.dotenv)
		var out bytes.Buffer
		if err := liveOwnMonitoring("on", &out); err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if after, _ := os.ReadFile(b.dotenv); !bytes.Equal(before, after) {
			t.Fatalf("%s: .env changed:\n%s", name, after)
		}
		for _, c := range b.docker() {
			for _, a := range c {
				if a == "prometheus_ha" || a == "alertmanager" {
					t.Fatalf("%s: docker argv names %s: %v", name, a, c)
				}
			}
		}
		if out.Len() != 0 {
			t.Fatalf("%s: stdout %q", name, out.String())
		}
	}
}

func TestOwnMonitoringRefusesABadRuntimeEnv(t *testing.T) {
	for name, runtime := range map[string]string{
		"no layout":      "SWG_COMPOSE_CMD='docker compose -p amastan -f docker-compose.yml'\n",
		"bad layout":     "SWG_LAYOUT='full'\nSWG_COMPOSE_CMD='docker compose -p amastan -f docker-compose.yml'\n",
		"bad compose":    "SWG_LAYOUT='ha'\nSWG_COMPOSE_CMD='sh -c id'\n",
		"bad module csv": haRuntime + "SWG_MODULES_ENABLED='core;id'\n",
	} {
		b := newOwnBox(t, runtime)
		b.plan = ownPlan(true, false, ownSet)
		var out bytes.Buffer
		if err := liveOwnMonitoring("on", &out); err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if len(b.calls) != 0 {
			t.Fatalf("%s: ran %v", name, b.calls)
		}
	}
}

func TestOwnMonitoringVerbThroughRun(t *testing.T) {
	restoreEnvAfterRun(t)
	b := newOwnBox(t, haRuntime)
	b.plan = ownPlan(true, false, ownSet)
	if code := run([]string{"own-monitoring", "on"}); code != 0 {
		body, _ := os.ReadFile(filepath.Join(b.root, "priv.log"))
		t.Fatalf("code=%d\n%s", code, body)
	}
	if code := run([]string{"own-monitoring", "loki"}); code != 2 {
		t.Fatalf("own-monitoring loki: code=%d, want 2", code)
	}
}

func ownContains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
