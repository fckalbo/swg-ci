package agent

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// W9-2 ruling R2 item 6 (docs/design/w9-2-metrics-export.md §4.6). On a built image (Community, Lite)
// the sidecar's host agent is amastan-agent (compose/community/appliance-services.yml:78), so it serves
// the same PUT /v1/metrics/remote-write as the Python host-agent serves on the HA lab.

const metricsPushPath = "/v1/metrics/remote-write"

func TestMetricsPushRouteServed(t *testing.T) {
	f := newFixture(t, "")
	code, out := f.do(t, http.MethodPut, metricsPushPath, `{"enabled":false,"destinations":[]}`)
	if code == http.StatusNotFound || code == http.StatusMethodNotAllowed {
		t.Fatalf("PUT %s = %d %v: amastan-agent has no metrics push route", metricsPushPath, code, out)
	}
}

func TestMetricsPushBodyNeverLogged(t *testing.T) {
	const canary = "w9-2-canary-0123456789abcdef"
	var mu sync.Mutex
	var logs []string
	h := New(Config{Token: testToken, Logf: func(format string, a ...any) {
		mu.Lock()
		logs = append(logs, fmt.Sprintf(format, a...))
		mu.Unlock()
	}}).Handler()
	body := `{"enabled":true,"destinations":[{"name":"../` + canary + `","url":"https://m.example.test/api/v1/push",` +
		`"profile":"operations","ca_pem":"x","token":"` + canary + `"}]}`
	req := httptest.NewRequest(http.MethodPut, metricsPushPath, strings.NewReader(body))
	req.Header.Set(TokenHeader, testToken)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("PUT %s with a name out of the folder = %d, want 400", metricsPushPath, rec.Code)
	}
	if strings.Contains(rec.Body.String(), canary) {
		t.Fatalf("refusal echoes the body")
	}
	mu.Lock()
	defer mu.Unlock()
	for _, l := range logs {
		if strings.Contains(l, canary) {
			t.Fatalf("PUT body logged: %q", l)
		}
	}
}
