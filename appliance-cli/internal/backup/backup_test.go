package backup_test

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/backup"
)

func TestCreateAndVerifyViaAPI(t *testing.T) {
	var createHits, verifyHits int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/backup/create":
			createHits++
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"filename":"swg-backup-fixture.json.gz","status":"created"}`)
		case r.Method == http.MethodPost && r.URL.Path == "/api/backup/verify":
			verifyHits++
			body, _ := io.ReadAll(r.Body)
			if !bytes.Contains(body, []byte(`"filename"`)) {
				http.Error(w, "missing filename", http.StatusBadRequest)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true,"filename":"swg-backup-fixture.json.gz"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("AMASTAN_ADMIN_TOKEN", "test-token")
	t.Setenv("SWG_ADMIN_TOKEN", "")
	t.Setenv("HOME", t.TempDir())

	var out, errb bytes.Buffer
	opts := backup.Options{
		BaseURL: srv.URL,
		HTTP:    srv.Client(),
		Stdout:  &out,
		Stderr:  &errb,
	}
	code := backup.Create(opts)
	if code != 0 {
		t.Fatalf("create exit=%d stderr=%s", code, errb.String())
	}
	if createHits != 1 {
		t.Fatalf("create hits=%d", createHits)
	}
	if !bytes.Contains(out.Bytes(), []byte(`"status"`)) {
		t.Fatalf("create stdout missing status: %s", out.String())
	}

	out.Reset()
	errb.Reset()
	code = backup.Verify(opts, "swg-backup-fixture.json.gz")
	if code != 0 {
		t.Fatalf("verify exit=%d stderr=%s stdout=%s", code, errb.String(), out.String())
	}
	if verifyHits != 1 {
		t.Fatalf("verify hits=%d", verifyHits)
	}
	if !bytes.Contains(out.Bytes(), []byte(`"ok"`)) {
		t.Fatalf("verify stdout missing ok: %s", out.String())
	}
}

func TestResolveRefusesMissingToken(t *testing.T) {
	t.Setenv("AMASTAN_ADMIN_TOKEN", "")
	t.Setenv("SWG_ADMIN_TOKEN", "")
	home := t.TempDir()
	t.Setenv("HOME", home)
	var errb bytes.Buffer
	code := backup.List(backup.Options{BaseURL: "http://127.0.0.1:9", Stderr: &errb})
	if code == 0 {
		t.Fatalf("expected failure without token")
	}
	if !bytes.Contains(bytes.ToLower(errb.Bytes()), []byte("token")) {
		t.Fatalf("stderr should mention token: %s", errb.String())
	}
}

func TestVerifyRequiresFilename(t *testing.T) {
	var errb bytes.Buffer
	code := backup.Verify(backup.Options{Stderr: &errb}, "  ")
	if code == 0 {
		t.Fatal("expected non-zero for empty filename")
	}
	if !strings.Contains(strings.ToLower(errb.String()), "filename") {
		t.Fatalf("stderr should mention filename: %s", errb.String())
	}
}
