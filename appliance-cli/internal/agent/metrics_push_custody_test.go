package agent

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// W9-2 ruling R4 items 2-3 (docs/design/w9-2-metrics-export.md §4.3, §4.6): the Go agent enforces the same
// refusals as the Python host-agent, behind the same UDS token gate. The URL cases are the shared file the
// sidecar and the Python agent tests read, so the three cannot drift.

type pushFixture struct {
	h       http.Handler
	dir     string
	mu      sync.Mutex
	chowns  map[string][2]int
	actions []string
	running bool
	logs    []string
}

func newPushFixture(t *testing.T) *pushFixture {
	t.Helper()
	f := &pushFixture{dir: t.TempDir(), chowns: map[string][2]int{}}
	f.h = New(Config{
		Token:      testToken,
		RuntimeEnv: filepath.Join(f.dir, "runtime.env"),
		Now:        func() time.Time { return testNow },
		Logf: func(format string, a ...any) {
			f.mu.Lock()
			f.logs = append(f.logs, format)
			f.mu.Unlock()
		},
		MetricsPushDir: filepath.Join(f.dir, "metrics-push"),
		MetricsPushRun: func(action string) error {
			f.mu.Lock()
			f.actions = append(f.actions, action)
			f.mu.Unlock()
			return nil
		},
		MetricsPushRunning: func() bool { return f.running },
		MetricsPushChown: func(path string, uid, gid int) error {
			f.mu.Lock()
			f.chowns[path] = [2]int{uid, gid}
			f.mu.Unlock()
			return nil
		},
		DataPrefixes: func() ([]netip.Prefix, error) {
			return []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}, nil
		},
	}).Handler()
	return f
}

func (f *pushFixture) put(t *testing.T, token, body string) int {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, metricsPushPath, strings.NewReader(body))
	if token != "" {
		req.Header.Set(TokenHeader, token)
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec.Code
}

func testCAPEM(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "ca.pem")
	writeCert(t, path, testNow.Add(24*time.Hour), []string{"ca.example.test"}, nil)
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func destBody(t *testing.T, enabled bool, name, url string, secrets bool) string {
	t.Helper()
	d := map[string]any{"name": name, "url": url, "profile": "operations"}
	if secrets {
		d["ca_pem"] = testCAPEM(t)
		d["token"] = "w9-2-canary-go-0123456789abcdef"
	}
	b, _ := json.Marshal(map[string]any{"enabled": enabled, "destinations": []any{d}})
	return string(b)
}

func secretsDir(f *pushFixture) string {
	return filepath.Join(f.dir, "metrics-push", "secrets", "remote_write")
}

func TestMetricsPushNeedsTheAgentToken(t *testing.T) {
	f := newPushFixture(t)
	body := `{"enabled":false,"destinations":[]}`
	if code := f.put(t, testToken, body); code != http.StatusOK {
		t.Fatalf("good token: %d, want 200", code)
	}
	if code := f.put(t, "", body); code != http.StatusUnauthorized {
		t.Fatalf("no token: %d, want 401", code)
	}
	if code := f.put(t, "wrong-"+testToken, body); code != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d, want 401", code)
	}
}

func TestMetricsPushFilesAre0600Nobody(t *testing.T) {
	f := newPushFixture(t)
	if code := f.put(t, testToken, destBody(t, false, "corp-mimir", "https://mimir.example.test/api/v1/push", true)); code != http.StatusOK {
		t.Fatalf("add: %d, want 200", code)
	}
	for _, name := range []string{"corp-mimir.token", "corp-mimir.ca.pem"} {
		p := filepath.Join(secretsDir(f), name)
		st, err := os.Lstat(p)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if st.Mode().Perm() != 0o600 || !st.Mode().IsRegular() {
			t.Fatalf("%s mode %v, want regular 0600", name, st.Mode())
		}
		if got := f.chowns[p]; got != [2]int{65534, 65534} {
			t.Fatalf("%s owner %v, want 65534:65534", name, got)
		}
	}
}

func TestMetricsPushRefusesNames(t *testing.T) {
	for _, name := range []string{"../escape", "a/b", "..", "Corp", ""} {
		f := newPushFixture(t)
		if code := f.put(t, testToken, destBody(t, true, name, "https://mimir.example.test/api/v1/push", true)); code != http.StatusBadRequest {
			t.Fatalf("name %q: %d, want 400", name, code)
		}
		if len(f.actions) != 0 {
			t.Fatalf("name %q: ran %v", name, f.actions)
		}
		if matches, _ := filepath.Glob(filepath.Join(f.dir, "*", "*", "*", "*")); len(matches) != 0 {
			t.Fatalf("name %q: wrote %v", name, matches)
		}
	}
}

func TestMetricsPushRefusesASymlinkOut(t *testing.T) {
	f := newPushFixture(t)
	if err := os.MkdirAll(secretsDir(f), 0o700); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(f.dir, "outside.txt")
	if err := os.WriteFile(outside, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(secretsDir(f), "corp-mimir.token")); err != nil {
		t.Fatal(err)
	}
	if code := f.put(t, testToken, destBody(t, true, "corp-mimir", "https://mimir.example.test/api/v1/push", true)); code != http.StatusBadRequest {
		t.Fatalf("symlink out: %d, want 400", code)
	}
	if b, _ := os.ReadFile(outside); string(b) != "keep" || len(f.actions) != 0 {
		t.Fatalf("symlink target changed (%q) or ran %v", b, f.actions)
	}
}

func TestMetricsPushSharedURLCases(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "..", "sidecar", "tests", "fixtures", "w9_2_url_custody_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Refuse []string `json:"refuse"`
		Keep   []string `json:"keep"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for _, u := range cases.Refuse {
		f := newPushFixture(t)
		if code := f.put(t, testToken, destBody(t, true, "corp-mimir", u, true)); code != http.StatusBadRequest {
			t.Errorf("refuse %s: %d, want 400", u, code)
		}
	}
	for _, u := range cases.Keep {
		f := newPushFixture(t)
		if code := f.put(t, testToken, destBody(t, false, "corp-mimir", u, true)); code != http.StatusOK {
			t.Errorf("keep %s: %d, want 200", u, code)
		}
	}
}

func TestMetricsPushStopRule(t *testing.T) {
	f := newPushFixture(t)
	steps := []struct {
		running bool
		body    string
		want    string
	}{
		{false, destBody(t, true, "corp-a", "https://a.example.test/api/v1/push", true), "start"},
		{true, destBody(t, true, "corp-a", "https://a.example.test/api/v1/push", false), "reload"},
		{true, `{"enabled":true,"destinations":[]}`, "stop"},
		{false, `{"enabled":false,"destinations":[]}`, ""},
	}
	for i, s := range steps {
		f.running = s.running
		f.actions = nil
		if code := f.put(t, testToken, s.body); code != http.StatusOK {
			t.Fatalf("step %d: %d, want 200", i, code)
		}
		got := strings.Join(f.actions, ",")
		if got != s.want {
			t.Fatalf("step %d: actions %q, want %q", i, got, s.want)
		}
	}
}
