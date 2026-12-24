package agent

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// W9-6 ruling Q1 (docs/design/w9-6-use-my-monitoring.md §5.2). On a built image the sidecar's host
// agent is amastan-agent, so it serves the same PUT /v1/monitoring/own as the Python host-agent on the
// HA lab. The body is {"own_monitoring": bool} only; amastan-priv own-monitoring decides what stops.

const ownMonitoringPath = "/v1/monitoring/own"

type ownRunner struct {
	calls []bool
	res   OwnMonitoringResult
	err   error
}

func (o *ownRunner) run(on bool) (OwnMonitoringResult, error) {
	o.calls = append(o.calls, on)
	return o.res, o.err
}

func ownServer(o *ownRunner) http.Handler {
	cfg := Config{Token: testToken}
	if o != nil {
		cfg.OwnMonitoringRun = o.run
	}
	return New(cfg).Handler()
}

func ownDo(t *testing.T, h http.Handler, body, token string) (int, map[string]any) {
	t.Helper()
	req := httptest.NewRequest(http.MethodPut, ownMonitoringPath, strings.NewReader(body))
	if token != "" {
		req.Header.Set(TokenHeader, token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	var out map[string]any
	_ = json.Unmarshal(rec.Body.Bytes(), &out)
	return rec.Code, out
}

func TestOwnMonitoringNeedsTheToken(t *testing.T) {
	o := &ownRunner{}
	h := ownServer(o)
	for _, tok := range []string{"", "wrong", testToken + "x"} {
		if code, _ := ownDo(t, h, `{"own_monitoring":true}`, tok); code != http.StatusUnauthorized {
			t.Fatalf("token %q: %d, want 401", tok, code)
		}
	}
	if len(o.calls) != 0 {
		t.Fatalf("ran without the token: %v", o.calls)
	}
}

func TestOwnMonitoringOnAndOff(t *testing.T) {
	for _, on := range []bool{true, false} {
		o := &ownRunner{res: OwnMonitoringResult{Stopped: []string{"grafana_ha", "loki"}}}
		if !on {
			o.res = OwnMonitoringResult{Started: []string{"grafana_ha", "loki"}}
		}
		body := `{"own_monitoring":false}`
		want := "off"
		if on {
			body, want = `{"own_monitoring":true}`, "on"
		}
		code, out := ownDo(t, ownServer(o), body, testToken)
		if code != http.StatusOK {
			t.Fatalf("on=%v: %d %v", on, code, out)
		}
		if len(o.calls) != 1 || o.calls[0] != on {
			t.Fatalf("runner calls %v, want [%v]", o.calls, on)
		}
		if out["state"] != want {
			t.Fatalf("state %v, want %s", out["state"], want)
		}
		for _, k := range []string{"stopped", "started"} {
			if _, ok := out[k].([]any); !ok {
				t.Fatalf("%s is not a list: %#v", k, out[k])
			}
		}
		if len(out) != 3 {
			t.Fatalf("reply keys %v, want state, stopped, started", out)
		}
	}
}

func TestOwnMonitoringRefusesAnyOtherBody(t *testing.T) {
	o := &ownRunner{}
	h := ownServer(o)
	for _, body := range []string{
		``, `{}`, `{"own_monitoring":"yes"}`, `{"own_monitoring":1}`, `{"own_monitoring":null}`,
		`{"own_monitoring":true,"services":["prometheus_ha"]}`, `{"on":true}`, `[true]`, `"on"`,
		`{"own_monitoring":true}{"own_monitoring":false}`, `{not json`,
	} {
		if code, out := ownDo(t, h, body, testToken); code != http.StatusBadRequest {
			t.Fatalf("body %q: %d %v, want 400", body, code, out)
		}
	}
	if len(o.calls) != 0 {
		t.Fatalf("ran on a refused body: %v", o.calls)
	}
}

func TestOwnMonitoringBodyCap(t *testing.T) {
	o := &ownRunner{}
	body := `{"own_monitoring":true,"pad":"` + strings.Repeat("x", 2048) + `"}`
	if code, _ := ownDo(t, ownServer(o), body, testToken); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("2 KiB body: %d, want 413", code)
	}
	if len(o.calls) != 0 {
		t.Fatal("ran on an oversized body")
	}
}

func TestOwnMonitoringWithoutARunnerIs503(t *testing.T) {
	if code, _ := ownDo(t, ownServer(nil), `{"own_monitoring":true}`, testToken); code != http.StatusServiceUnavailable {
		t.Fatalf("no runner: %d, want 503", code)
	}
}

func TestOwnMonitoringConflictIs409NamingBothSettings(t *testing.T) {
	o := &ownRunner{err: ErrOwnMonitoringConflict}
	code, out := ownDo(t, ownServer(o), `{"own_monitoring":true}`, testToken)
	if code != http.StatusConflict {
		t.Fatalf("conflict: %d %v, want 409", code, out)
	}
	detail, _ := out["detail"].(string)
	if detail != OwnMonitoringConflict {
		t.Fatalf("detail %q, want the fixed refusal", detail)
	}
	for _, needle := range []string{"SWG_OWN_MONITORING", "--modules", "obs_full", "Nothing changed"} {
		if !strings.Contains(detail, needle) {
			t.Fatalf("refusal %q does not name %s", detail, needle)
		}
	}
}

func TestOwnMonitoringFailureIs503(t *testing.T) {
	o := &ownRunner{err: errors.New("docker stop loki: exit status 1: secret-ish output")}
	code, out := ownDo(t, ownServer(o), `{"own_monitoring":true}`, testToken)
	if code != http.StatusServiceUnavailable {
		t.Fatalf("failure: %d %v, want 503", code, out)
	}
	if strings.Contains(out["detail"].(string), "secret-ish") {
		t.Fatal("the runner's error text is echoed to the sidecar")
	}
}

func TestOwnMonitoringNeverReportsPrometheusOrAlertmanager(t *testing.T) {
	for _, res := range []OwnMonitoringResult{
		{Stopped: []string{"loki", "prometheus_ha"}},
		{Started: []string{"alertmanager"}},
	} {
		o := &ownRunner{res: res}
		if code, out := ownDo(t, ownServer(o), `{"own_monitoring":true}`, testToken); code != http.StatusServiceUnavailable {
			t.Fatalf("%v: %d %v, want 503", res, code, out)
		}
	}
}

func TestParseOwnMonitoringReply(t *testing.T) {
	good := "noise\n" + `{"state":"on","stopped":["grafana_ha","loki"],"started":[]}` + "\n"
	res, err := ParseOwnMonitoringReply(true, []byte(good))
	if err != nil || strings.Join(res.Stopped, ",") != "grafana_ha,loki" || len(res.Started) != 0 {
		t.Fatalf("good reply: %v %v", res, err)
	}
	for name, raw := range map[string]string{
		"empty":       "",
		"not json":    "OK\n",
		"wrong state": `{"state":"off","stopped":[],"started":[]}`,
		"no lists":    `{"state":"on"}`,
		"not a list":  `{"state":"on","stopped":"loki","started":[]}`,
		"never":       `{"state":"on","stopped":["prometheus_ha"],"started":[]}`,
		"extra key":   `{"state":"on","stopped":[],"started":[],"services":["x"]}`,
		"bad name":    `{"state":"on","stopped":["loki;id"],"started":[]}`,
	} {
		if _, err := ParseOwnMonitoringReply(true, []byte(raw)); err == nil {
			t.Fatalf("%s: accepted %q", name, raw)
		}
	}
}
