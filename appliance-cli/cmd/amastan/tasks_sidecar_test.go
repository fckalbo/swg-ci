package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/tasks"
)

func TestTasksListIncludesSidecarViaAuthenticatedAPI(t *testing.T) {
	hostDir := t.TempDir()
	_, err := tasks.WriteHostRecord(hostDir, tasks.Record{
		ID:        "t-host-only",
		Kind:      "setup.apply",
		State:     tasks.StateDone,
		StartedBy: "appliance",
		StartedAt: time.Now().UTC().Add(-time.Hour),
		UpdatedAt: time.Now().UTC().Add(-time.Hour),
		Title:     tasks.I18n{Key: "task.title.setupApply"},
		Source:    "host",
	})
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/tasks" {
			http.NotFound(w, r)
			return
		}
		auth := r.Header.Get("Authorization")
		if !strings.HasPrefix(auth, "Bearer ") || strings.TrimSpace(strings.TrimPrefix(auth, "Bearer ")) == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"ok": true,
			"items": []map[string]any{
				{
					"id":         "t-side-1",
					"kind":       "backup.create",
					"state":      "running",
					"started_by": "sara.l",
					"started_at": time.Now().UTC().Add(-2 * time.Minute).Format(time.RFC3339),
					"title":      map[string]any{"key": "task.title.backupCreate"},
					"source":     "sidecar",
					"steps": []map[string]any{
						{"name": map[string]any{"key": "task.step.collect"}, "state": "done"},
						{"name": map[string]any{"key": "task.step.writeFile"}, "state": "current"},
					},
				},
			},
		})
	}))
	defer srv.Close()

	t.Setenv("SWG_ADMIN_URL", srv.URL)
	t.Setenv("AMASTAN_ADMIN_TOKEN", "test-admin-token-not-printed")
	t.Setenv("SWG_ADMIN_TOKEN", "")

	var stdout, stderr bytes.Buffer
	code := runTasksList(&stdout, &stderr, hostDir, "", "", false, false)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr.String(), stdout.String())
	}
	out := stdout.String()
	if strings.Contains(out, "test-admin-token-not-printed") {
		t.Fatalf("token must never be printed: %q", out)
	}
	if !strings.Contains(out, "t-side-1") {
		t.Fatalf("sidecar task missing from amastan tasks:\n%s", out)
	}
	if !strings.Contains(out, "t-host-only") {
		t.Fatalf("host task missing from amastan tasks:\n%s", out)
	}
	// Step index must advance to the current step (2 of 2), not stay stuck at 1.
	if !strings.Contains(out, "step 2 of 2") {
		t.Fatalf("CLI step index must advance; got:\n%s", out)
	}
}

func TestTasksListSidecarUnreachableSaysNotKnown(t *testing.T) {
	hostDir := t.TempDir()
	t.Setenv("SWG_ADMIN_URL", "http://127.0.0.1:1")
	t.Setenv("AMASTAN_ADMIN_TOKEN", "test-admin-token")
	var stdout, stderr bytes.Buffer
	code := runTasksList(&stdout, &stderr, hostDir, "", "", false, false)
	if code != 0 {
		t.Fatalf("exit=%d stderr=%q", code, stderr.String())
	}
	combined := stdout.String() + stderr.String()
	if !strings.Contains(combined, "sidecar tasks: not known") {
		t.Fatalf("unreachable API must say not known, got:\n%s", combined)
	}
	// Must not look like an empty successful sidecar list with no explanation.
	if strings.Contains(combined, "sidecar tasks: 0") {
		t.Fatalf("must not report empty sidecar list: %q", combined)
	}
	_ = filepath.Separator
}
