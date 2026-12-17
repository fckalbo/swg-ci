package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

// updateLiveRoot is a disposable live root for the update verbs: update root, tasks dir and
// release.env all under it (never the host's /etc or /var/lib), docker probe pointed at nothing.
func updateLiveRoot(t *testing.T) string {
	t.Helper()
	root := livePrivTestRoot(t)
	rel := filepath.Join(root, "etc/amastan/release.env")
	if err := os.MkdirAll(filepath.Dir(rel), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(rel, []byte("AMASTAN_PRODUCT_IMAGE_TAG=r1.1.0-abc\nAMASTAN_RELEASE_VERSION=r1.1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AMASTAN_RELEASE_ENV_FORCE", rel)
	t.Setenv("AMASTAN_DOCKER_BIN", filepath.Join(root, "no-docker"))
	return root
}

func taskRecords(t *testing.T, root, kind string) []map[string]any {
	t.Helper()
	dir := filepath.Join(root, "var/lib/amastan/tasks")
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []map[string]any
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		raw, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		var rec map[string]any
		if err := json.Unmarshal(raw, &rec); err != nil {
			t.Fatal(err)
		}
		if rec["kind"] == kind {
			out = append(out, rec)
		}
	}
	return out
}

// W4-U r3 follow-up 2: the Long task of an update or rollback started from System › Updates
// (amastan-agent passes --started-by=admin-ui) records started_by "admin-ui", one started by
// `amastan update` records "cli", and a direct run of amastan-priv at the console keeps "console".
func TestUpdateVerbsRecordWhoStartedThem(t *testing.T) {
	cases := []struct {
		extra []string
		want  string
	}{
		{[]string{"--started-by=admin-ui"}, "admin-ui"},
		{[]string{"--started-by=cli"}, "cli"},
		{nil, "console"},
	}
	for _, c := range cases {
		t.Run("rollback "+c.want, func(t *testing.T) {
			root := updateLiveRoot(t)
			prev := filepath.Join(root, "var/lib/amastan/update/previous/release.env")
			if err := os.MkdirAll(filepath.Dir(prev), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(prev, []byte("AMASTAN_PRODUCT_IMAGE_TAG=r1.0.9-abc\nAMASTAN_RELEASE_VERSION=r1.0.9\n"), 0o640); err != nil {
				t.Fatal(err)
			}
			// Stop the rollback at the restart: the record is written before it.
			testStackRestarter = func() error { return errors.New("test: no stack") }
			t.Cleanup(func() { testStackRestarter = nil })
			if err := runUpdateVerb(priv.VerbUpdateRollback, c.extra); err == nil {
				t.Fatal("rollback must fail at the test restart")
			}
			recs := taskRecords(t, root, "rollback")
			if len(recs) != 1 || recs[0]["started_by"] != c.want {
				t.Fatalf("rollback task records %v, want one with started_by %q", recs, c.want)
			}
		})
		t.Run("apply "+c.want, func(t *testing.T) {
			root := updateLiveRoot(t)
			args := append([]string{"/var/lib/amastan/update/upload/0123456789abcdef0123456789abcdef"}, c.extra...)
			// No bundle and no docker probe: the pre-check refuses and records a failed task.
			if err := runUpdateVerb(priv.VerbUpdateApply, args); err == nil {
				t.Fatal("apply must be refused without a bundle")
			}
			recs := taskRecords(t, root, "update")
			if len(recs) != 1 || recs[0]["started_by"] != c.want || recs[0]["state"] != "failed" {
				t.Fatalf("update task records %v, want one failed with started_by %q", recs, c.want)
			}
		})
	}
	t.Run("free text refused", func(t *testing.T) {
		root := updateLiveRoot(t)
		prev := filepath.Join(root, "var/lib/amastan/update/previous/release.env")
		if err := os.MkdirAll(filepath.Dir(prev), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(prev, []byte("AMASTAN_RELEASE_VERSION=r1.0.9\n"), 0o640); err != nil {
			t.Fatal(err)
		}
		testStackRestarter = func() error { return errors.New("test: no stack") }
		t.Cleanup(func() { testStackRestarter = nil })
		if err := runUpdateVerb(priv.VerbUpdateRollback, []string{"--started-by=sara.l"}); err == nil {
			t.Fatal("free-text started-by must be refused")
		}
		if _, err := os.Stat(filepath.Join(root, "var/lib/amastan/tasks")); err == nil {
			if recs := taskRecords(t, root, "rollback"); len(recs) != 0 {
				t.Fatalf("a refused started-by still started a rollback: %v", recs)
			}
		}
	})
}
