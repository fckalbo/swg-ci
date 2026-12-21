//go:build linux

package linuxagent

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// W7-LINUX L6 (parity row 16): `amastan-agent support-bundle`, the Linux counterpart of
// scripts/pilot/Collect-SWG-Support.ps1. Same content classes (system, service, processes, agent
// status, version, signature, proxy, CA trust, network, events, state), the same redaction of
// state.json (device_token, device_token_enc, desired_state_json, signed_counters) and more: no
// token, no enrolment code and no key anywhere in the bundle, even when a log line carries one.
// Root only; the file is root 0600, never written through a link; it lists what it holds.

// The Windows bundle's files and their Linux counterparts.
var supportWant = []string{
	"CONTENTS.txt",
	"agent-status.txt",  // SWG-Agent-CLI.exe status
	"agent-version.txt", // file versions
	"ca-trust.txt",      // Cert:\LocalMachine\Root (Amastan)
	"events.txt",        // Application event log (SWG) -> journal of the unit
	"network.txt",       // ipconfig /all
	"processes.txt",     // Get-Process SWG-Agent*
	"proxy.txt",         // WinINet / WinHTTP proxy
	"service.txt",       // Get-Service SWGAgent; sc qc
	"signature.txt",     // Authenticode -> dpkg --verify + bundle pin fingerprints
	"state-redacted.json",
	"system.txt", // Get-ComputerInfo
}

type supportRig struct {
	out     string
	root    string
	chowned int
	token   string
	keyFile []byte
	calls   []string
}

const jwtLike = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJkZXYtMSJ9.c2lnbmF0dXJlLXZhbHVl"

func newSupportRig(t *testing.T, euid int) *supportRig {
	t.Helper()
	g := &supportRig{out: t.TempDir(), root: t.TempDir(), token: "tok-SECRET-417"}
	dir := filepath.Join(t.TempDir(), "amastan-agent")
	t.Setenv("PILOT_STATE_DIR", dir)
	identity.ClearProtectorsForTest()
	if err := identity.NewStore().Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: g.token, Server: "https://192.0.2.79:8443"}); err != nil {
		t.Fatal(err)
	}
	// What else a state.json holds (as on Windows): the redaction must cover all of it.
	if err := state.PatchKeys(map[string]any{
		"desired_state_json": `{"software":{"browsers":[{"id":"chrome"}]}}`,
		"signed_counters":    map[string]int64{"swg-agent-software-v2": 7},
		"appliance_pin":      map[string]any{"ca_sha256": "aa", "box_key_pem": "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAPINKEY\n-----END PUBLIC KEY-----\n"},
	}); err != nil {
		t.Fatal(err)
	}
	if raw, err := os.ReadFile(filepath.Join(dir, "device-token.key")); err == nil {
		g.keyFile = bytes.TrimSpace(raw)
	}
	for name, body := range map[string]string{
		"runtime-status.json": `{"proxy_ok":true,"overall":"ok"}`,
		"software-job.json":   `{"id":"chrome","phase":"done","percent":100}`,
		"agent-update.json":   `{"from":"1.1.0","to":"1.2.0","phase":"updated"}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files := map[string]string{
		"etc/os-release":                                        "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\nID=ubuntu\n",
		"etc/environment":                                       "PATH=\"/usr/bin\"\nhttp_proxy=http://192.0.2.79:80/\nCORP_API_PASSWORD=hunter2\n",
		"etc/dconf/db/amastan.d/00-amastan-proxy":               "[system/proxy]\nmode='manual'\n",
		"etc/opt/chrome/policies/managed/amastan.json":          `{"ProxyMode":"fixed_servers"}`,
		"usr/share/amastan-agent/bundle/ca.crt":                 "-----BEGIN CERTIFICATE-----\nMIIBCAcert\n-----END CERTIFICATE-----\n",
		"usr/share/amastan-agent/bundle/box-public-key.pem":     "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEABUNDLEKEY\n-----END PUBLIC KEY-----\n",
		"usr/share/amastan-agent/bundle/appliance-address.json": `{"version":1,"data_address":"192.0.2.79"}`,
		"etc/resolv.conf":                                       "nameserver 192.0.2.53\n",
	}
	for rel, body := range files {
		p := filepath.Join(g.root, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	old := supportHost
	t.Cleanup(func() { supportHost = old })
	supportHost = supportSystem{
		Root: g.root,
		Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
			cmd := name + " " + strings.Join(args, " ")
			g.calls = append(g.calls, cmd)
			switch {
			case strings.HasSuffix(name, "journalctl"):
				return []byte(strings.Join([]string{
					"Dec 20 10:00:00 pc-01 amastan-agent[42]: swg-agent heartbeat ok",
					"Dec 20 10:00:01 pc-01 amastan-agent[42]: GET /pilot/status Authorization: Bearer " + g.token,
					"Dec 20 10:00:02 pc-01 sudo[7]: amastan-agent enroll --server http://192.0.2.79:8010 --code ABCD-EFGH-2345",
					"Dec 20 10:00:03 pc-01 amastan-agent[42]: refresh got " + jwtLike,
					"Dec 20 10:00:04 pc-01 amastan-agent[42]: leaked token=" + g.token + " in a message",
					"-----BEGIN PRIVATE KEY-----",
					"MC4CAQAwBQYDK2VwBCIEIPRIVATEKEYBYTES",
					"-----END PRIVATE KEY-----",
				}, "\n")), nil
			case strings.HasSuffix(name, "systemctl"):
				return []byte("amastan-agent.service - Amastan agent\n   Active: active (running)\n"), nil
			case strings.HasSuffix(name, "dpkg-query"):
				return []byte("amastan-agent 1.2.0 ii \n"), nil
			}
			return []byte("ok\n"), nil
		},
		Euid:     func() int { return euid },
		Now:      func() time.Time { return time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC) },
		Hostname: func() (string, error) { return "pc-01", nil },
		Chown:    func(*os.File) error { g.chowned++; return nil },
	}
	return g
}

func (g *supportRig) path() string {
	return filepath.Join(g.out, "amastan-agent-support-pc-01-20261220-100000.zip")
}

func readZip(t *testing.T, path string) (map[string]string, []string) {
	t.Helper()
	zr, err := zip.OpenReader(path)
	if err != nil {
		t.Fatal(err)
	}
	defer zr.Close()
	files := map[string]string{}
	var names []string
	for _, f := range zr.File {
		rc, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(rc)
		rc.Close()
		files[f.Name] = string(b)
		names = append(names, f.Name)
	}
	sort.Strings(names)
	return files, names
}

func TestSupportBundleHasTheWindowsContentClassesAndNoSecret(t *testing.T) {
	g := newSupportRig(t, 0)
	code, out := run(t, "", "support-bundle", "--out", g.out)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	fi, err := os.Lstat(g.path())
	if err != nil {
		t.Fatalf("no bundle at the expected path: %v\n%s", err, out)
	}
	if fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
		t.Fatalf("bundle mode %v, want a regular 0600 file", fi.Mode())
	}
	if g.chowned != 1 {
		t.Fatal("the bundle is not given to root")
	}
	files, names := readZip(t, g.path())
	for _, want := range supportWant {
		if _, ok := files[want]; !ok {
			t.Errorf("bundle lacks %s (has %v)", want, names)
		}
	}
	// It says what it holds: every file in the zip is listed, in the output and in CONTENTS.txt.
	for _, n := range names {
		if !strings.Contains(out, n) {
			t.Errorf("output does not list %s:\n%s", n, out)
		}
		if n != "CONTENTS.txt" && !strings.Contains(files["CONTENTS.txt"], n) {
			t.Errorf("CONTENTS.txt does not list %s", n)
		}
	}
	if !strings.Contains(out, g.path()) || !strings.Contains(out, "0600") {
		t.Fatalf("output must name the file and its mode:\n%s", out)
	}

	all := strings.Join(func() []string {
		var v []string
		for _, n := range names {
			v = append(v, files[n])
		}
		return v
	}(), "\n")
	never := []string{g.token, "ABCD-EFGH-2345", jwtLike, "PRIVATEKEYBYTES", "hunter2", "CORP_API_PASSWORD", "PINKEY", "BUNDLEKEY"}
	if len(g.keyFile) > 0 {
		never = append(never, string(g.keyFile))
	}
	raw, _ := os.ReadFile(state.Path())
	var st map[string]any
	_ = json.Unmarshal(raw, &st)
	if enc, ok := st["device_token_enc"].(string); ok && enc != "" {
		never = append(never, enc)
	}
	for _, s := range never {
		if strings.Contains(all, s) {
			t.Errorf("the bundle holds a secret %q", s)
		}
	}

	var red map[string]any
	if err := json.Unmarshal([]byte(files["state-redacted.json"]), &red); err != nil {
		t.Fatalf("state-redacted.json: %v\n%s", err, files["state-redacted.json"])
	}
	for _, k := range []string{"device_token_enc", "desired_state_json", "signed_counters", "appliance_pin"} {
		if red[k] != "<redacted>" {
			t.Errorf("state %s = %v, want <redacted>", k, red[k])
		}
	}
	if red["device_id"] != "dev-1" || red["server"] != "https://192.0.2.79:8443" {
		t.Errorf("the redaction removed what support needs: %v", red)
	}
	// What support needs is there: the journal (redacted), the proxy line, the agent's update.
	for file, want := range map[string]string{
		"events.txt":        "heartbeat ok",
		"proxy.txt":         "http_proxy=http://192.0.2.79:80/",
		"agent-version.txt": "1.2.0",
		"system.txt":        "Ubuntu 24.04.1 LTS",
		"signature.txt":     "box-public-key.pem",
	} {
		if !strings.Contains(files[file], want) {
			t.Errorf("%s lacks %q:\n%s", file, want, files[file])
		}
	}
	if !strings.Contains(files["events.txt"], "<redacted>") {
		t.Errorf("events.txt shows no redaction:\n%s", files["events.txt"])
	}
}

func TestSupportBundleRedactsALegacyClearToken(t *testing.T) {
	g := newSupportRig(t, 0)
	// An older state.json with the token in clear (as the Windows script also expects).
	if err := os.WriteFile(state.Path(), []byte(`{"device_id":"dev-1","device_token":"tok-LEGACY-9","server":"https://192.0.2.79:8443"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	g.token = "tok-LEGACY-9"
	code, out := run(t, "", "support-bundle", "--out", g.out)
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	files, _ := readZip(t, g.path())
	for name, body := range files {
		if strings.Contains(body, "tok-LEGACY-9") {
			t.Fatalf("%s holds the clear token", name)
		}
	}
	var red map[string]any
	_ = json.Unmarshal([]byte(files["state-redacted.json"]), &red)
	if red["device_token"] != "<redacted>" {
		t.Fatalf("device_token = %v", red["device_token"])
	}
}

func TestSupportBundleIsRootOnly(t *testing.T) {
	g := newSupportRig(t, 1000)
	code, out := run(t, "", "support-bundle", "--out", g.out)
	if code == 0 || !strings.Contains(out, "root") {
		t.Fatalf("exit %d, want a refusal that says to run it as root:\n%s", code, out)
	}
	if left, _ := os.ReadDir(g.out); len(left) != 0 {
		t.Fatalf("a refused run wrote %v", left)
	}
	if len(g.calls) != 0 {
		t.Fatalf("a refused run collected: %v", g.calls)
	}
}

func TestSupportBundleNeverWritesThroughALink(t *testing.T) {
	g := newSupportRig(t, 0)
	target := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(target, []byte("keep me"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, g.path()); err != nil {
		t.Fatal(err)
	}
	code, out := run(t, "", "support-bundle", "--out", g.out)
	if code == 0 {
		t.Fatalf("wrote through a planted link:\n%s", out)
	}
	if b, _ := os.ReadFile(target); string(b) != "keep me" {
		t.Fatalf("the link's target was changed: %q", b)
	}
}

func TestSupportBundleUsage(t *testing.T) {
	code, out := run(t, "", "help")
	if code != 0 || !strings.Contains(out, "support-bundle") {
		t.Fatalf("usage does not list support-bundle (exit %d):\n%s", code, out)
	}
}

// Round 3 (core review P4): the bundle collects the apt proxy file the network area writes
// (linuxpolicy: /etc/apt/apt.conf.d/99zz-amastan-proxy), not a name the agent never writes.
func TestSupportBundleCollectsTheAptProxyFileTheAgentWrites(t *testing.T) {
	g := newSupportRig(t, 0)
	apt := filepath.Join(g.root, "etc", "apt", "apt.conf.d", "99zz-amastan-proxy")
	if err := os.MkdirAll(filepath.Dir(apt), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(apt, []byte("Acquire::http::Proxy \"http://192.0.2.79:80/\";\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, out := run(t, "", "support-bundle", "--out", g.out); code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	files, _ := readZip(t, g.path())
	if !strings.Contains(files["proxy.txt"], "99zz-amastan-proxy") || !strings.Contains(files["proxy.txt"], "Acquire::http::Proxy") {
		t.Fatalf("proxy.txt lacks the agent's apt proxy file:\n%s", files["proxy.txt"])
	}
}
