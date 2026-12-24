package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// W9-4 (ruling R3): the packed appliance's agent serves the same three broker routes as the lab
// host agent (host-agent/swg_host_agent/app.py + broker_ops.py), with the same payloads, so the
// sidecar client does not change. sidecar/tests/test_w9_4_host_agent_route_parity.py keeps the
// two route sets equal.

const brokerSecret = "s3cr3t-Value-W9-4-never-echoed"

type brokerCall struct {
	verb, path, body string
	mode, dirMode    fs.FileMode
}

type brokerFixture struct {
	*fixture
	staging string
	egress  string
	mu      sync.Mutex
	calls   []brokerCall
	logs    []string
	result  BrokerResult
	err     error
}

func newBrokerFixture(t *testing.T) *brokerFixture {
	t.Helper()
	bf := &brokerFixture{fixture: &fixture{dir: t.TempDir()}}
	bf.staging = filepath.Join(bf.dir, "run", "amastan", "keycloak-broker")
	bf.egress = filepath.Join(bf.dir, "run", "amastan", "mgmt-egress.json")
	bf.srv = New(Config{
		Token:            testToken,
		Now:              func() time.Time { return testNow },
		BrokerStagingDir: bf.staging,
		MgmtEgressState:  bf.egress,
		BrokerRun: func(_ context.Context, verb, path string) (BrokerResult, error) {
			c := brokerCall{verb: verb, path: path}
			if raw, err := os.ReadFile(path); err == nil {
				c.body = string(raw)
			}
			if fi, err := os.Lstat(path); err == nil {
				c.mode = fi.Mode().Perm()
			}
			if fi, err := os.Lstat(filepath.Dir(path)); err == nil {
				c.dirMode = fi.Mode().Perm()
			}
			bf.mu.Lock()
			defer bf.mu.Unlock()
			bf.calls = append(bf.calls, c)
			return bf.result, bf.err
		},
		Logf: func(format string, args ...any) {
			bf.mu.Lock()
			bf.logs = append(bf.logs, fmt.Sprintf(format, args...))
			bf.mu.Unlock()
		},
	})
	bf.h = bf.srv.Handler()
	return bf
}

func applyBody(revision int) string {
	return fmt.Sprintf(`{"revision":%d,"alias":"corp-idp","present":true,"enabled":false,"settings":{`+
		`"alias":"corp-idp","display_name":"Corp","issuer":"https://idp.example.com/realms/corp",`+
		`"authorization_url":"https://idp.example.com/auth","token_url":"https://idp.example.com/token",`+
		`"jwks_url":"https://idp.example.com/certs","client_id":"amastan","client_secret":%q}}`, revision, brokerSecret)
}

func testBody(revision int) string {
	return fmt.Sprintf(`{"revision":%d,"alias":"corp-idp","present":true,"enabled":false,"settings":{`+
		`"alias":"corp-idp","display_name":"Corp","issuer":"https://idp.example.com/realms/corp",`+
		`"authorization_url":"https://idp.example.com/auth","token_url":"https://idp.example.com/token",`+
		`"jwks_url":"https://idp.example.com/certs","client_id":"amastan"}}`, revision)
}

func (bf *brokerFixture) raw(t *testing.T, method, path, body string) (int, string) {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set(TokenHeader, testToken)
	rec := httptest.NewRecorder()
	bf.h.ServeHTTP(rec, req)
	return rec.Code, rec.Body.String()
}

func assertNoFiles(t *testing.T, dir string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("staging folder not empty: %v", entries)
	}
}

func TestBrokerRoutesNeedTheToken(t *testing.T) {
	bf := newBrokerFixture(t)
	for _, rt := range [][2]string{
		{http.MethodPost, "/v1/priv/keycloak-broker-apply"},
		{http.MethodPost, "/v1/priv/keycloak-broker-test"},
		{http.MethodGet, "/v1/net/mgmt-egress"},
	} {
		req := httptest.NewRequest(rt[0], rt[1], strings.NewReader(applyBody(1)))
		rec := httptest.NewRecorder()
		bf.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without token: %d", rt[0], rt[1], rec.Code)
		}
	}
	if len(bf.calls) != 0 {
		t.Fatalf("helper ran without the token: %v", bf.calls)
	}
}

func TestBrokerApplyStagesAPrivateFileAndPassesOnlyItsPath(t *testing.T) {
	bf := newBrokerFixture(t)
	bf.result = BrokerResult{Stdout: []byte("progress\n{\"alias\":\"corp-idp\",\"revision\":7,\"state\":\"applied\",\"detail\":\"\"}\n")}
	code, out := bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-apply", applyBody(7))
	if code != http.StatusOK {
		t.Fatalf("apply: %d %v", code, out)
	}
	if out["state"] != "applied" || out["revision"] != float64(7) || out["detail"] != "" {
		t.Fatalf("apply result: %v", out)
	}
	if len(bf.calls) != 1 {
		t.Fatalf("calls: %v", bf.calls)
	}
	c := bf.calls[0]
	if c.verb != "keycloak-broker-apply" || c.path != filepath.Join(bf.staging, "req-7.json") {
		t.Fatalf("argv: %q %q", c.verb, c.path)
	}
	if c.mode != 0o600 || c.dirMode != 0o700 {
		t.Fatalf("modes: file %o dir %o", c.mode, c.dirMode)
	}
	var staged, sent map[string]any
	if err := json.Unmarshal([]byte(c.body), &staged); err != nil {
		t.Fatalf("staged file is not JSON: %v", err)
	}
	_ = json.Unmarshal([]byte(applyBody(7)), &sent)
	if fmt.Sprint(staged) != fmt.Sprint(sent) {
		t.Fatalf("staged %v, sent %v", staged, sent)
	}
	assertNoFiles(t, bf.staging)
}

func TestBrokerApplyFileIsDeletedOnFailureAndStaleFileReplaced(t *testing.T) {
	bf := newBrokerFixture(t)
	if err := os.MkdirAll(bf.staging, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bf.staging, "req-3.json"), []byte("old"), 0o644); err != nil {
		t.Fatal(err)
	}
	bf.result = BrokerResult{Stdout: []byte("no json here"), ExitCode: 1}
	code, out := bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-apply", applyBody(3))
	if code != http.StatusOK || out["state"] != "failed" || out["detail"] != "the identity service step failed (exit 1)" {
		t.Fatalf("failed apply: %d %v", code, out)
	}
	if bf.calls[0].mode != 0o600 || !strings.Contains(bf.calls[0].body, `"revision":3`) {
		t.Fatalf("stale file not replaced: %+v", bf.calls[0])
	}
	assertNoFiles(t, bf.staging)
}

func TestBrokerApplyNeverReturnsOrLogsTheSecret(t *testing.T) {
	bf := newBrokerFixture(t)
	bf.result = BrokerResult{
		Stdout:   []byte(`{"revision":4,"state":"failed","detail":"bad secret ` + brokerSecret + `"}`),
		Stderr:   []byte("trace " + brokerSecret),
		ExitCode: 1,
	}
	code, text := bf.raw(t, http.MethodPost, "/v1/priv/keycloak-broker-apply", applyBody(4))
	if code != http.StatusOK || strings.Contains(text, brokerSecret) || !strings.Contains(text, "[redacted]") {
		t.Fatalf("apply answer: %d %s", code, text)
	}
	for _, l := range bf.logs {
		if strings.Contains(l, brokerSecret) {
			t.Fatalf("secret logged: %q", l)
		}
	}
	if len(bf.logs) == 0 {
		t.Fatal("a failed helper run must be logged")
	}
}

func TestBrokerHelperFailuresArePlain(t *testing.T) {
	cases := []struct {
		err  error
		want string
	}{
		{fmt.Errorf("start: %w", exec.ErrNotFound), "the privileged helper (amastan-priv) is not installed"},
		{fmt.Errorf("start: %w", fs.ErrNotExist), "the privileged helper (amastan-priv) is not installed"},
		{context.DeadlineExceeded, "the identity service step did not finish within 120 s"},
	}
	for _, tc := range cases {
		bf := newBrokerFixture(t)
		bf.err = tc.err
		code, out := bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-apply", applyBody(5))
		if code != http.StatusOK || out["state"] != "failed" || out["detail"] != tc.want {
			t.Fatalf("%v: %d %v", tc.err, code, out)
		}
		assertNoFiles(t, bf.staging)
	}
	bf := newBrokerFixture(t)
	bf.err = context.DeadlineExceeded
	_, out := bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-test", testBody(5))
	if out["detail"] != "the identity service step did not finish within 90 s" || out["ok"] != false {
		t.Fatalf("test timeout: %v", out)
	}
	bf = newBrokerFixture(t)
	bf.result = BrokerResult{Stdout: []byte("")}
	_, out = bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-apply", applyBody(5))
	if out["detail"] != "the identity service step gave no result" {
		t.Fatalf("no result: %v", out)
	}
}

func TestBrokerTestUsesItsOwnFileAndRefusesASecret(t *testing.T) {
	bf := newBrokerFixture(t)
	bf.result = BrokerResult{Stdout: []byte(`{"state":"tested","ok":true,"revision":9,"detail":""}`)}
	code, out := bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-test", testBody(9))
	if code != 200 || out["state"] != "tested" || out["ok"] != true || out["revision"] != float64(9) {
		t.Fatalf("test: %d %v", code, out)
	}
	if c := bf.calls[0]; c.verb != "keycloak-broker-test" || c.path != filepath.Join(bf.staging, "test-9.json") {
		t.Fatalf("argv: %+v", c)
	}
	assertNoFiles(t, bf.staging)

	bf.result = BrokerResult{Stdout: []byte(`{"state":"failed","ok":false,"revision":9,"detail":"the issuer does not match"}`), ExitCode: 1}
	_, out = bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-test", testBody(9))
	if out["state"] != "failed" || out["ok"] != false || out["detail"] != "the issuer does not match" {
		t.Fatalf("failed test: %v", out)
	}
	// ok without state tested is not a pass.
	bf.result = BrokerResult{Stdout: []byte(`{"state":"applied","ok":true,"revision":9}`)}
	_, out = bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-test", testBody(9))
	if out["state"] != "failed" || out["ok"] != false {
		t.Fatalf("ok without tested: %v", out)
	}

	calls := len(bf.calls)
	code, text := bf.raw(t, http.MethodPost, "/v1/priv/keycloak-broker-test", applyBody(9))
	if code != http.StatusBadRequest || !strings.Contains(text, "a Test request never carries the client secret") ||
		strings.Contains(text, brokerSecret) {
		t.Fatalf("test with secret: %d %s", code, text)
	}
	if len(bf.calls) != calls {
		t.Fatal("helper ran for a refused Test")
	}
	assertNoFiles(t, bf.staging)
}

func TestBrokerRequestShapeIsCheckedBeforeAnythingIsWritten(t *testing.T) {
	good := `"alias":"corp-idp","present":true,"enabled":false`
	settings := `"settings":{"alias":"corp-idp","client_secret":"` + brokerSecret + `"}`
	cases := []struct{ body, want string }{
		{``, "invalid broker request"},
		{`{not json`, "invalid broker request"},
		{`[1,2]`, "broker request has unexpected fields"},
		{`{"revision":1,` + good + `,` + settings + `,"tls_insecure":true}`, "broker request has unexpected fields"},
		{`{"revision":true,` + good + `,` + settings + `}`, "broker request revision must be a positive integer"},
		{`{"revision":0,` + good + `,` + settings + `}`, "broker request revision must be a positive integer"},
		{`{"revision":1.5,` + good + `,` + settings + `}`, "broker request revision must be a positive integer"},
		{`{"revision":1000000000000,` + good + `,` + settings + `}`, "broker request revision must be a positive integer"},
		{`{"revision":"1",` + good + `,` + settings + `}`, "broker request revision must be a positive integer"},
		{`{"revision":1,"alias":"Corp","present":true,"enabled":false,` + settings + `}`, "broker request alias is not valid"},
		{`{"revision":1,"alias":"corp-idp","present":"yes","enabled":false,` + settings + `}`, "broker request present must be true or false"},
		{`{"revision":1,"alias":"corp-idp","present":true,"enabled":1,` + settings + `}`, "broker request enabled must be true or false"},
		{`{"revision":1,` + good + `}`, "broker request settings are not valid"},
		{`{"revision":1,` + good + `,"settings":{"role":"admin","client_secret":"` + brokerSecret + `"}}`, "broker request settings are not valid"},
		{`{"revision":1,` + good + `,"settings":{"client_id":5,"client_secret":"` + brokerSecret + `"}}`, "broker request settings must be text"},
		{`{"revision":1,` + good + `,"settings":{"alias":"other-idp","client_secret":"` + brokerSecret + `"}}`, "broker request alias does not match its settings"},
	}
	for _, tc := range cases {
		bf := newBrokerFixture(t)
		code, text := bf.raw(t, http.MethodPost, "/v1/priv/keycloak-broker-apply", tc.body)
		if code != http.StatusBadRequest || !strings.Contains(text, tc.want) || strings.Contains(text, brokerSecret) {
			t.Fatalf("%s: %d %s (want %q)", tc.body, code, text, tc.want)
		}
		if len(bf.calls) != 0 {
			t.Fatalf("%s: helper ran", tc.body)
		}
		assertNoFiles(t, bf.staging)
	}
	// A removal carries no settings (present false), and is accepted.
	bf := newBrokerFixture(t)
	bf.result = BrokerResult{Stdout: []byte(`{"revision":2,"state":"applied"}`)}
	code, out := bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-apply",
		`{"revision":2,"alias":"corp-idp","present":false,"enabled":false,"settings":null}`)
	if code != 200 || out["state"] != "applied" {
		t.Fatalf("removal: %d %v", code, out)
	}
}

func TestBrokerRoutesAreMutations(t *testing.T) {
	bf := newBrokerFixture(t)
	bf.result = BrokerResult{Stdout: []byte(`{"revision":1,"state":"applied"}`)}
	for i := 0; i < mutationsPerMinute; i++ {
		if code, _ := bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-apply", applyBody(1)); code != 200 {
			t.Fatalf("apply %d: %d", i, code)
		}
	}
	if code, _ := bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-test", testBody(1)); code != http.StatusTooManyRequests {
		t.Fatalf("over limit: %d", code)
	}
	if code, _ := bf.do(t, http.MethodGet, "/v1/net/mgmt-egress", ""); code != 200 {
		t.Fatalf("the egress read is not limited: %d", code)
	}
}

func TestBrokerRoutesUnavailableWithoutHelperOrStaging(t *testing.T) {
	f := newFixture(t, "")
	for _, p := range []string{"/v1/priv/keycloak-broker-apply", "/v1/priv/keycloak-broker-test"} {
		if code, _ := f.do(t, http.MethodPost, p, applyBody(1)); code != http.StatusServiceUnavailable {
			t.Fatalf("%s unconfigured: %d", p, code)
		}
	}
}

func TestBrokerStagingFolderMustNotBeASymlink(t *testing.T) {
	bf := newBrokerFixture(t)
	elsewhere := filepath.Join(bf.dir, "elsewhere")
	if err := os.MkdirAll(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(bf.staging), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, bf.staging); err != nil {
		t.Fatal(err)
	}
	code, _ := bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-apply", applyBody(1))
	if code != http.StatusInternalServerError || len(bf.calls) != 0 {
		t.Fatalf("symlinked staging: %d calls %d", code, len(bf.calls))
	}
	assertNoFiles(t, elsewhere)
}

// R3d P4: the staging failure log names what went wrong, never the staging path.
func TestBrokerStagingFailureLogHasNoPath(t *testing.T) {
	bf := newBrokerFixture(t)
	elsewhere := filepath.Join(bf.dir, "elsewhere")
	if err := os.MkdirAll(elsewhere, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(bf.staging), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, bf.staging); err != nil {
		t.Fatal(err)
	}
	if code, _ := bf.do(t, http.MethodPost, "/v1/priv/keycloak-broker-apply", applyBody(1)); code != http.StatusInternalServerError {
		t.Fatalf("code %d", code)
	}
	bf.mu.Lock()
	logs := strings.Join(bf.logs, "\n")
	bf.mu.Unlock()
	if !strings.Contains(logs, "broker request not staged: the staging folder is not a real directory") {
		t.Fatalf("logs %q", logs)
	}
	if strings.Contains(logs, bf.staging) || strings.Contains(logs, bf.dir) {
		t.Fatalf("the log names the staging path: %q", logs)
	}

	// Any other failure: the operation and the system error, without the path.
	if got := stagingFailure(&os.PathError{Op: "mkdir", Path: "/run/amastan/keycloak-broker", Err: syscall.EACCES}); got != "mkdir: permission denied" {
		t.Fatalf("stagingFailure %q", got)
	}
}

func TestMgmtEgressState(t *testing.T) {
	cases := []struct {
		content *string
		ready   any
		state   string
		reason  string
	}{
		{nil, nil, "unknown", "the management egress state is not written"},
		{ptr("{not json"), nil, "unknown", "the management egress state cannot be read"},
		{ptr(`["ready"]`), nil, "unknown", "the management egress state cannot be read"},
		{ptr(`{"state":"ready"}`), true, "ready", ""},
		{ptr(`{"state":"degraded","reason":"one route"}`), true, "degraded", ""},
		{ptr(`{"state":"not_ready","reason":"management_plane_closed"}`), false, "not_ready", "the management network is closed"},
		{ptr(`{"state":"not_ready","reason":"bridge amastan-mgmt0 missing"}`), false, "not_ready", "bridge amastan-mgmt0 missing"},
		{ptr(`{"state":"not_ready"}`), false, "not_ready", "no reason given"},
		{ptr(`{"state":"weird"}`), nil, "unknown", "the management egress state cannot be read"},
	}
	for _, tc := range cases {
		bf := newBrokerFixture(t)
		if tc.content != nil {
			if err := os.MkdirAll(filepath.Dir(bf.egress), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(bf.egress, []byte(*tc.content), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		code, out := bf.do(t, http.MethodGet, "/v1/net/mgmt-egress", "")
		if code != 200 || out["ready"] != tc.ready || out["state"] != tc.state || out["reason"] != tc.reason {
			t.Fatalf("%v: %d %v", tc.content, code, out)
		}
		if _, ok := out["ready"]; !ok {
			t.Fatalf("ready key missing: %v", out)
		}
	}
}

func ptr(s string) *string { return &s }

// The production runner: absolute helper path, verb and file path only, exit code kept, timeout and
// a missing helper reported as such.
func TestPrivBrokerRunner(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "priv.sh")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"args:$1:$2\"\necho oops >&2\n[ \"$1\" = slow ] && exec sleep 5\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	run := PrivBrokerRunner(script)
	res, err := run(context.Background(), "keycloak-broker-test", "/run/amastan/keycloak-broker/test-1.json")
	if err != nil || res.ExitCode != 3 || strings.TrimSpace(string(res.Stdout)) != "args:keycloak-broker-test:/run/amastan/keycloak-broker/test-1.json" ||
		strings.TrimSpace(string(res.Stderr)) != "oops" {
		t.Fatalf("run: %+v %v", res, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := run(ctx, "slow", "x"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout: %v", err)
	}
	if _, err := PrivBrokerRunner(filepath.Join(dir, "missing"))(context.Background(), "v", "p"); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing helper: %v", err)
	}
	if !filepath.IsAbs(DefaultBrokerStagingDir) || DefaultBrokerStagingDir != "/run/amastan/keycloak-broker" ||
		DefaultMgmtEgressState != "/run/amastan/egress/mgmt-egress.json" {
		t.Fatalf("defaults: %q %q", DefaultBrokerStagingDir, DefaultMgmtEgressState)
	}
}
