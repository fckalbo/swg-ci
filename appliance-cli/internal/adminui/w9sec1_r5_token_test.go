package adminui

// W9-SEC1 R5 (CTO call): AMASTAN_ADMIN_TOKEN is an input credential, not a test override. It is
// sent as the bearer header and never written to stdout, stderr or an error: on success, on a
// sidecar error and when the sidecar cannot be reached. Guard (passes before and after R5).

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const r5Token = "r5-admin-token-never-printed"

func TestTheAdminTokenIsSentButNeverPrinted(t *testing.T) {
	sent := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = r.Header.Get("Authorization")
		if r.Method == http.MethodPut {
			http.Error(w, `{"detail":"forbidden"}`, http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"scheme":"https"}`))
	}))
	defer srv.Close()
	t.Setenv("AMASTAN_ADMIN_TOKEN", r5Token)
	t.Setenv("SWG_ADMIN_TOKEN", "")
	t.Setenv("HOME", t.TempDir())
	for name, run := range map[string]func(Options) int{
		"show ok":     Show,
		"set 403":     func(o Options) int { o.Scheme, o.Confirm = "https", true; return SetHTTPS(o) },
		"unreachable": func(o Options) int { o.BaseURL = "http://127.0.0.1:1"; o.HTTP = nil; return Show(o) },
	} {
		var out, errb bytes.Buffer
		sent = ""
		run(Options{BaseURL: srv.URL, HTTP: srv.Client(), Stdout: &out, Stderr: &errb})
		if name != "unreachable" && sent != "Bearer "+r5Token {
			t.Fatalf("%s: bearer header %q", name, sent)
		}
		if strings.Contains(out.String()+errb.String(), r5Token) {
			t.Fatalf("%s: token printed:\nstdout %s\nstderr %s", name, out.String(), errb.String())
		}
	}
}
