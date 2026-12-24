package update

// W9-4 rulings R3 item 4 and R3b item 2: the production glue of the upgrade pre-check's directory
// probe (§7.1). What the upgrade changes is the SOURCE of LDAP traffic: after it, Keycloak leaves by
// the management egress, SNAT to SWG_MGMT_IP. So the probe dials every directory address FROM THE
// HOST WITH THE SOURCE BOUND TO SWG_MGMT_IP (never the data address, never a container path).
// keycloak-init only lists the addresses (--directory-targets: connectionUrl, never the bind
// credential) through the installed compose command (root, scrubbed environment, fixed docker
// path). Single sign-on off is "not applicable"; anything that does not give a clean answer is an
// error, which PreCheckWarnings turns into the plain "could not check" warning. The warnings are
// printed by `amastan update verify|precheck|apply` (and in --json), and never refuse.

import (
	"bytes"
	"encoding/json"
	"net"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

const ssoComposeCmdForTest = "docker compose -p amastan-community -f docker-compose.yml --profile appliance --profile sso"

func TestDirectoryProbeArgv(t *testing.T) {
	argv, sso, err := directoryProbeArgv(ssoComposeCmdForTest)
	want := []string{"docker", "compose", "-p", "amastan-community", "-f", "docker-compose.yml", "--profile", "appliance",
		"--profile", "sso", "run", "--rm", "--no-deps", "-T", "keycloak-init",
		"python3", "/scripts/keycloak_configure_ai_swg.py", "--directory-targets"}
	if err != nil || !sso || !reflect.DeepEqual(argv, want) {
		t.Fatalf("argv %q sso=%v err=%v", argv, sso, err)
	}
	if _, sso, err := directoryProbeArgv(communityComposeCmdForTest); err != nil || sso {
		t.Fatalf("no --profile sso must be single sign-on off: sso=%v err=%v", sso, err)
	}
	for _, bad := range []string{"", "podman compose -p x", "docker compose -p x --env-file /tmp/e",
		"docker compose -p x -f", "docker compose -p x; rm -rf /"} {
		if _, _, err := directoryProbeArgv(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

func TestParseDirectoryTargets(t *testing.T) {
	applicable, targets, err := parseDirectoryTargets([]byte("Creating keycloak-init ...\n" +
		`{"applicable": true, "targets": ["dc01.corp.example:636", "[2001:db8::10]:389"]}` + "\n"))
	if err != nil || !applicable || !reflect.DeepEqual(targets, []string{"dc01.corp.example:636", "[2001:db8::10]:389"}) {
		t.Fatalf("targets %v %v %v", applicable, targets, err)
	}
	applicable, targets, err = parseDirectoryTargets([]byte(`{"applicable": false, "targets": []}`))
	if err != nil || applicable || len(targets) != 0 {
		t.Fatalf("no directory: %v %v %v", applicable, targets, err)
	}
	for _, bad := range []string{"", "no json", `{"applicable": true}`, `{"applicable": "yes", "targets": []}`,
		`{"applicable": true, "targets": "dc01:389"}`, `{"applicable": true, "targets": []}`,
		`{"applicable": true, "targets": ["dc01"]}`, `{"applicable": true, "targets": ["dc01:0"]}`,
		`{"applicable": true, "targets": ["dc01:99999"]}`, `{"applicable": true, "targets": [":389"]}`} {
		if _, _, err := parseDirectoryTargets([]byte(bad)); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
}

// listenOn opens a TCP listener on 127.0.0.1 and records the source address of every connection.
func listenOn(t *testing.T) (port int, sources chan string) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	sources = make(chan string, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
			sources <- host
			_ = c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port, sources
}

func closedPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return p
}

// The source of every dial is SWG_MGMT_IP: 127.0.0.2 here (any 127/8 address is local on Linux),
// seen as the peer address by the listener on 127.0.0.1.
func TestDialFromMgmtBindsTheSourceAddress(t *testing.T) {
	port, sources := listenOn(t)
	closed := closedPort(t)
	targets := []string{"127.0.0.1:" + strconv.Itoa(port), "127.0.0.1:" + strconv.Itoa(closed)}
	unreached, err := dialFromMgmt(targets, "127.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(unreached, []string{"127.0.0.1:" + strconv.Itoa(closed)}) {
		t.Fatalf("unreached %v", unreached)
	}
	if got := <-sources; got != "127.0.0.2" {
		t.Fatalf("source %q, want the management address 127.0.0.2", got)
	}
	for _, bad := range []string{"", "not-an-ip", "dc01.corp.example", "0.0.0.0", "::"} {
		if _, err := dialFromMgmt(targets, bad); err == nil {
			t.Fatalf("management address %q accepted", bad)
		}
	}
}

func writeComposeFile(t *testing.T) {
	t.Helper()
	writeProbeFile(t, filepath.Join(InstallRoot(), "docker-compose.yml"), "services: {}\n", 0o644)
}

func TestDirectoryProbeDialsFromTheManagementAddress(t *testing.T) {
	port, sources := listenOn(t)
	closed := closedPort(t)
	root := probeRoot(t)
	// SWG_DATA_IP is present and must never be used.
	writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+ssoComposeCmdForTest, "SWG_MGMT_IP=127.0.0.2", "SWG_DATA_IP=127.0.0.3")
	writeComposeFile(t)
	argsFile := fakeDocker(t, `{"applicable": true, "targets": ["127.0.0.1:`+strconv.Itoa(port)+`", "127.0.0.1:`+strconv.Itoa(closed)+`"]}`, 0)

	deps := DefaultDeps()
	if deps.DirectoryFromMgmt == nil {
		t.Fatal("DefaultDeps must wire the directory probe")
	}
	p, err := deps.DirectoryFromMgmt()
	if err != nil || !p.Applicable || !p.Reachable || p.MgmtIP != "127.0.0.2" ||
		!reflect.DeepEqual(p.Unreached, []string{"127.0.0.1:" + strconv.Itoa(closed)}) {
		t.Fatalf("probe %+v err %v", p, err)
	}
	if got := <-sources; got != "127.0.0.2" {
		t.Fatalf("dialled from %q, want SWG_MGMT_IP 127.0.0.2 (never SWG_DATA_IP)", got)
	}
	wantArgs := "compose -p amastan-community -f docker-compose.yml --profile appliance --profile sso run --rm --no-deps -T " +
		"keycloak-init python3 /scripts/keycloak_configure_ai_swg.py --directory-targets"
	if got := readArgs(t, argsFile); got != wantArgs {
		t.Fatalf("docker argv %q, want %q", got, wantArgs)
	}
}

func TestDirectoryProbeNoAnswerWarnsByName(t *testing.T) {
	closed := closedPort(t)
	root := probeRoot(t)
	writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+ssoComposeCmdForTest, "SWG_MGMT_IP=127.0.0.2")
	writeComposeFile(t)
	fakeDocker(t, `{"applicable": true, "targets": ["127.0.0.1:`+strconv.Itoa(closed)+`"]}`, 0)
	deps := DefaultDeps()
	ws := PreCheckWarnings(&Manifest{}, deps)
	if len(ws) != 1 || ws[0].Key != "update.warnDirectoryFromMgmt" || !strings.Contains(ws[0].Msg, "127.0.0.2") ||
		!strings.Contains(ws[0].Msg, "127.0.0.1:"+strconv.Itoa(closed)) {
		t.Fatalf("warnings %+v", ws)
	}
}

func TestDirectoryProbeSSOOffRunsNothing(t *testing.T) {
	root := probeRoot(t)
	writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+communityComposeCmdForTest, "SWG_MGMT_IP=192.0.2.10")
	argsFile := fakeDocker(t, "", 0)
	p, err := DefaultDeps().DirectoryFromMgmt()
	if err != nil || p.Applicable {
		t.Fatalf("sso off: %+v %v", p, err)
	}
	if got := readArgs(t, argsFile); got != "" {
		t.Fatalf("docker ran with single sign-on off: %q", got)
	}
}

func TestDirectoryProbeFailuresAreUncheckedNeverSilent(t *testing.T) {
	good := `{"applicable": true, "targets": ["127.0.0.1:389"]}`
	cases := map[string]func(t *testing.T, root string){
		"runtime.env missing": func(t *testing.T, root string) {},
		"compose file missing": func(t *testing.T, root string) {
			writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+ssoComposeCmdForTest, "SWG_MGMT_IP=127.0.0.2")
			fakeDocker(t, good, 0)
		},
		"management address missing": func(t *testing.T, root string) {
			writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+ssoComposeCmdForTest, "SWG_DATA_IP=127.0.0.3")
			writeComposeFile(t)
			fakeDocker(t, good, 0)
		},
		"keycloak-init fails": func(t *testing.T, root string) {
			writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+ssoComposeCmdForTest, "SWG_MGMT_IP=127.0.0.2")
			writeComposeFile(t)
			fakeDocker(t, "", 1)
		},
		"older keycloak-init without the mode": func(t *testing.T, root string) {
			writeRuntimeEnv(t, root, "SWG_COMPOSE_CMD="+ssoComposeCmdForTest, "SWG_MGMT_IP=127.0.0.2")
			writeComposeFile(t)
			fakeDocker(t, "usage: keycloak_configure_ai_swg.py: unrecognized arguments", 0)
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			root := probeRoot(t)
			setup(t, root)
			deps := DefaultDeps()
			if _, err := deps.DirectoryFromMgmt(); err == nil {
				t.Fatal("must be an error")
			}
			ws := PreCheckWarnings(&Manifest{}, deps)
			if len(ws) != 1 || ws[0].Key != "update.warnDirectoryUnchecked" {
				t.Fatalf("warnings %+v", ws)
			}
		})
	}
}

func TestWarningsArePrintedAndInJSON(t *testing.T) {
	ws := []Warning{{Key: "update.warnDirectoryFromMgmt", Msg: "Allow 192.0.2.10 in the firewall."}}
	var buf bytes.Buffer
	printWarnings(&buf, ws)
	if got := buf.String(); got != "WARNING: Allow 192.0.2.10 in the firewall.\n" {
		t.Fatalf("printed %q", got)
	}
	buf.Reset()
	printWarnings(&buf, nil)
	if buf.Len() != 0 {
		t.Fatalf("no warning prints nothing: %q", buf.String())
	}
	raw, _ := json.Marshal(warningsJSON(ws))
	if string(raw) != `[{"key":"update.warnDirectoryFromMgmt","msg":"Allow 192.0.2.10 in the firewall."}]` {
		t.Fatalf("json %s", raw)
	}
	raw, _ = json.Marshal(warningsJSON(nil))
	if string(raw) != `[]` {
		t.Fatalf("empty json %s", raw)
	}
}

// R3b item 3: `amastan update verify --json` (what the Admin UI update page gets through the host
// agent) carries the warnings, so the operator reads them before pressing Install.
func TestVerifyJSONCarriesTheWarnings(t *testing.T) {
	vr := &VerifyResult{Manifest: &Manifest{ReleaseVersion: "1.1.0", Edition: "community"}, ManifestSHA256: "ab"}
	ws := []Warning{{Key: "update.warnDirectoryFromMgmt", Msg: "Allow 192.0.2.10 in the firewall."}}
	out := verifyJSON(vr, ws)
	raw, _ := json.Marshal(out["warnings"])
	if string(raw) != `[{"key":"update.warnDirectoryFromMgmt","msg":"Allow 192.0.2.10 in the firewall."}]` {
		t.Fatalf("warnings %s", raw)
	}
	if out["ok"] != true || out["release_version"] != "1.1.0" || out["edition"] != "community" || out["manifest_sha256"] != "ab" {
		t.Fatalf("verify json %v", out)
	}
	raw, _ = json.Marshal(verifyJSON(vr, nil)["warnings"])
	if string(raw) != `[]` {
		t.Fatalf("no warnings must still be a list: %s", raw)
	}
}
