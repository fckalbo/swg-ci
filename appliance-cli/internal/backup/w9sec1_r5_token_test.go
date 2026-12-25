package backup_test

// W9-SEC1 R5 (CTO call): AMASTAN_ADMIN_TOKEN is an input credential, not a test override. It is
// sent as the bearer header and never written to stdout or stderr: on success, on a sidecar error
// and when the sidecar cannot be reached. Guard (passes before and after R5).

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/backup"
)

const r5Token = "r5-backup-token-never-printed"

func TestTheBackupTokenIsSentButNeverPrinted(t *testing.T) {
	sent := ""
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = r.Header.Get("Authorization")
		if r.URL.Query().Get("filename") != "" || strings.Contains(r.URL.Path, "verify") {
			http.Error(w, `{"detail":"not found"}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true,"items":[]}`))
	}))
	defer srv.Close()
	t.Setenv("AMASTAN_ADMIN_TOKEN", r5Token)
	t.Setenv("SWG_ADMIN_TOKEN", "")
	t.Setenv("HOME", t.TempDir())
	for name, run := range map[string]func(backup.Options) int{
		"list ok":     backup.List,
		"verify 404":  func(o backup.Options) int { return backup.Verify(o, "swg-backup-missing.json.gz") },
		"unreachable": func(o backup.Options) int { o.BaseURL = "http://127.0.0.1:1"; o.HTTP = nil; return backup.List(o) },
	} {
		var out, errb bytes.Buffer
		sent = ""
		run(backup.Options{BaseURL: srv.URL, HTTP: srv.Client(), Stdout: &out, Stderr: &errb})
		if name != "unreachable" && sent != "Bearer "+r5Token {
			t.Fatalf("%s: bearer header %q", name, sent)
		}
		if strings.Contains(out.String()+errb.String(), r5Token) {
			t.Fatalf("%s: token printed:\nstdout %s\nstderr %s", name, out.String(), errb.String())
		}
	}
}
