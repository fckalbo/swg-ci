package main

// W9-4 ruling Q3 (CTO, P2 finding): the Test's keycloak-init run reaches the company provider only by
// W9-1e's management egress. SWG_COMPOSE_CMD never carries the overlay (W9-1 R4g), so before this
// fix the Test ran on keycloak-internal, a masqueraded bridge, out of the host's default route.
//
//   - the host firewall's state (/run/amastan/egress/mgmt-egress.json) says ready or degraded: the
//     Test's argv carries -f compose/overlays/mgmt-egress.yml (last -f, before "run"), and W9-1's
//     model check (amastan_mgmt_egress_gate, switch on) passes on that argv before the run;
//   - closed, missing or unreadable state, or a refused model: the Test does not run (no fall back
//     to the default route), and the summary carries the §7.2 reason;
//   - the apply only talks to Keycloak's admin API: it is unchanged.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

const (
	brokerTestReq   = "/run/amastan/keycloak-broker/test-3.json"
	brokerApplyReq  = "/run/amastan/keycloak-broker/req-3.json"
	brokerOverlay   = "compose/overlays/mgmt-egress.yml"
	brokerClosedDoc = `{"iface": null, "not_ready_since": 1766400000, "reason": "management_plane_closed", "src": null, "state": "not_ready", "subnet": "172.31.4.0/28"}`
)

type brokerEgressRig struct {
	root   string
	gates  [][]string
	runs   [][]string
	gate   error
	stdout bytes.Buffer
}

func newBrokerEgressRig(t *testing.T) *brokerEgressRig {
	t.Helper()
	restoreEnvAfterRun(t)
	rig := &brokerEgressRig{root: livePrivTestRoot(t)}
	if code := run([]string{"runtime-set", "SWG_COMPOSE_CMD=" + brokerCompose}); code != 0 {
		t.Fatalf("runtime-set: %d", code)
	}
	oldGate, oldRun, oldOut := testKeycloakBrokerGate, testKeycloakBrokerRun, keycloakBrokerStdout
	testKeycloakBrokerGate = func(compose []string) error {
		rig.gates = append(rig.gates, append([]string{}, compose...))
		return rig.gate
	}
	testKeycloakBrokerRun = func(argv []string) error {
		rig.runs = append(rig.runs, append([]string{}, argv...))
		return nil
	}
	keycloakBrokerStdout = &rig.stdout
	t.Cleanup(func() { testKeycloakBrokerGate, testKeycloakBrokerRun, keycloakBrokerStdout = oldGate, oldRun, oldOut })
	return rig
}

// state writes the host firewall's file in the test root (nil: no file; "<dir>": a directory there).
func (rig *brokerEgressRig) state(t *testing.T, content *string) {
	t.Helper()
	p := filepath.Join(rig.root, strings.TrimPrefix(update.MgmtEgressStateLogical, "/"))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if content == nil {
		return
	}
	if *content == "<dir>" {
		if err := os.Mkdir(p, 0o755); err != nil {
			t.Fatal(err)
		}
		return
	}
	if err := os.WriteFile(p, []byte(*content+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
}

func (rig *brokerEgressRig) summary(t *testing.T) map[string]any {
	t.Helper()
	lines := strings.Split(strings.TrimSpace(rig.stdout.String()), "\n")
	var out map[string]any
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &out); err != nil {
		t.Fatalf("no JSON summary on stdout: %q", rig.stdout.String())
	}
	return out
}

func str(s string) *string { return &s }

func TestKeycloakBrokerTestRefusesWithoutAnOpenEgress(t *testing.T) {
	cases := []struct {
		name    string
		content *string
		reason  string
	}{
		{"closed", str(brokerClosedDoc), "the management network is closed"},
		{"closed, other reason", str(`{"state":"not_ready","reason":"mgmt_route_missing"}`), "mgmt_route_missing"},
		{"missing", nil, "the management egress state is not written"},
		{"not JSON", str("{not json"), "the management egress state cannot be read"},
		{"no state word", str(`{"reason":"x"}`), "the management egress state cannot be read"},
		{"unknown state word", str(`{"state":"open"}`), "the management egress state cannot be read"},
		{"a directory, not a file", str("<dir>"), "the management egress state cannot be read"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rig := newBrokerEgressRig(t)
			rig.state(t, c.content)
			err := liveKeycloakBroker(priv.VerbKeycloakBrokerTest, brokerTestReq)
			want := "the management egress is not ready (" + c.reason + ")"
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("want a refusal naming %q, got %v", want, err)
			}
			if len(rig.gates) != 0 || len(rig.runs) != 0 {
				t.Fatalf("nothing may be rendered or run: gates %v runs %v", rig.gates, rig.runs)
			}
			s := rig.summary(t)
			if s["state"] != "failed" || s["ok"] != false || !strings.Contains(s["detail"].(string), want) {
				t.Fatalf("summary: %v", s)
			}
		})
	}
}

func TestKeycloakBrokerTestRunsOnTheOverlayWhenReadyOrDegraded(t *testing.T) {
	for _, st := range []string{"ready", "degraded"} {
		t.Run(st, func(t *testing.T) {
			rig := newBrokerEgressRig(t)
			rig.state(t, str(`{"state":"`+st+`","src":"10.0.2.15","iface":"ens3","subnet":"172.31.4.0/28","reason":null}`))
			if err := liveKeycloakBroker(priv.VerbKeycloakBrokerTest, brokerTestReq); err != nil {
				t.Fatal(err)
			}
			wantCompose := append(strings.Fields(brokerCompose), "-f", brokerOverlay)
			if len(rig.gates) != 1 || !slices.Equal(rig.gates[0], wantCompose) {
				t.Fatalf("the model check runs once on the overlay argv: %q, want %q", rig.gates, wantCompose)
			}
			if len(rig.runs) != 1 {
				t.Fatalf("one run: %q", rig.runs)
			}
			argv := rig.runs[0]
			if !slices.Equal(argv[:len(wantCompose)], wantCompose) || argv[len(wantCompose)] != "run" {
				t.Fatalf("the run is the checked argv, then run: %q", argv)
			}
			if !strings.HasSuffix(strings.Join(argv, " "), "keycloak-init python3 /scripts/keycloak_configure_ai_swg.py --test-broker-request /run/broker-request.json") {
				t.Fatalf("test argv: %q", argv)
			}
		})
	}
}

// Every state, every outcome: a Test that runs carries the overlay, after every other -f and once.
func TestKeycloakBrokerTestNeverRunsWithoutTheOverlay(t *testing.T) {
	for _, content := range []*string{
		nil, str(brokerClosedDoc), str("{"), str(`{"state":"ready"}`), str(`{"state":"degraded"}`),
		str(`{"state":"not_ready"}`), str(`{"state":"READY"}`),
	} {
		rig := newBrokerEgressRig(t)
		rig.state(t, content)
		_ = liveKeycloakBroker(priv.VerbKeycloakBrokerTest, brokerTestReq)
		for _, argv := range rig.runs {
			runAt := slices.Index(argv, "run")
			var files []string
			for i := 0; i+1 < runAt; i++ {
				if argv[i] == "-f" {
					files = append(files, argv[i+1])
				}
			}
			if len(files) == 0 || files[len(files)-1] != brokerOverlay || slices.Index(files, brokerOverlay) != len(files)-1 {
				t.Fatalf("state %v: the Test ran without the overlay last: %q", content, argv)
			}
		}
	}
}

func TestKeycloakBrokerTestDoesNotRunWhenTheModelCheckRefuses(t *testing.T) {
	rig := newBrokerEgressRig(t)
	rig.state(t, str(`{"state":"ready"}`))
	rig.gate = errors.New("mgmt_egress_overlay_missing")
	err := liveKeycloakBroker(priv.VerbKeycloakBrokerTest, brokerTestReq)
	if err == nil || !strings.Contains(err.Error(), "mgmt_egress_overlay_missing") {
		t.Fatalf("want the gate's refusal, got %v", err)
	}
	if len(rig.gates) != 1 || len(rig.runs) != 0 {
		t.Fatalf("checked once, never run: gates %d runs %d", len(rig.gates), len(rig.runs))
	}
	if s := rig.summary(t); s["state"] != "failed" || s["ok"] != false {
		t.Fatalf("summary: %v", s)
	}
}

func TestKeycloakBrokerTestWithoutAModelCheckDoesNotRun(t *testing.T) {
	rig := newBrokerEgressRig(t)
	rig.state(t, str(`{"state":"ready"}`))
	testKeycloakBrokerGate = nil
	if err := liveKeycloakBroker(priv.VerbKeycloakBrokerTest, brokerTestReq); err == nil {
		t.Fatal("no model check: the Test must not run")
	}
	if len(rig.runs) != 0 {
		t.Fatalf("ran without the model check: %q", rig.runs)
	}
}

func TestKeycloakBrokerApplyIsUnchangedByTheEgress(t *testing.T) {
	rig := newBrokerEgressRig(t)
	rig.state(t, str(brokerClosedDoc))
	if err := liveKeycloakBroker(priv.VerbKeycloakBrokerApply, brokerApplyReq); err != nil {
		t.Fatal(err)
	}
	if len(rig.gates) != 0 || len(rig.runs) != 1 || slices.Contains(rig.runs[0], brokerOverlay) {
		t.Fatalf("apply: gates %q runs %q", rig.gates, rig.runs)
	}
}

func TestStoredComposeNamingTheEgressOverlayIsRefused(t *testing.T) {
	stored := brokerCompose + " -f " + brokerOverlay
	for _, c := range []struct{ verb, req string }{
		{priv.VerbKeycloakBrokerApply, brokerApplyReq}, {priv.VerbKeycloakBrokerTest, brokerTestReq},
	} {
		if _, err := keycloakBrokerComposeArgv(stored, c.verb, c.req); err == nil {
			t.Fatalf("%s: a stored argv naming the overlay must be refused (R4g: only the start paths add it)", c.verb)
		}
	}
}

// The real model check: W9-1's amastan_mgmt_egress_gate from lib-stack-prepare.sh, sourced as the
// shipped code does, with a fake docker that prints the rendered model.
func TestKeycloakBrokerModelCheckIsW9_1sGate(t *testing.T) {
	repo, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(repo, "scripts/appliance/stack-prepare/lib-stack-prepare.sh")); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	on := `{"networks":{"mgmt-egress":{"driver_opts":{"com.docker.network.bridge.name":"amastan-mgmt0"}},"keycloak-internal":{}},` +
		`"services":{"keycloak-init":{"networks":{"mgmt-egress":{"gw_priority":100},"keycloak-internal":null}},"siem-exporter":{"networks":{"mgmt-egress":null}}}}`
	off := `{"networks":{"keycloak-internal":{}},"services":{"keycloak-init":{"networks":{"keycloak-internal":null}}}}`
	compose := append(strings.Fields(brokerCompose), "-f", brokerOverlay)
	for _, c := range []struct {
		name, model string
		ok          bool
	}{{"keycloak-init on the bridge", on, true}, {"no bridge in the model", off, false}} {
		model := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "-")+".json")
		if err := os.WriteFile(model, []byte(c.model), 0o644); err != nil {
			t.Fatal(err)
		}
		// The gate runs with amastan-priv's clean environment: the fake docker names its model itself.
		docker := filepath.Join(dir, "docker-"+strings.ReplaceAll(c.name, " ", "-"))
		script := "#!/bin/bash\n[[ \"${*: -3}\" == \"config --format json\" ]] || exit 9\ncat '" + model + "'\n"
		if err := os.WriteFile(docker, []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
		err := keycloakBrokerEgressGate(context.Background(), repo, docker, compose)
		if (err == nil) != c.ok {
			t.Fatalf("%s: gate err %v", c.name, err)
		}
		if !c.ok && !strings.Contains(err.Error(), "mgmt_egress_overlay_missing") {
			t.Fatalf("%s: the gate's own code must be named: %v", c.name, err)
		}
	}
}
