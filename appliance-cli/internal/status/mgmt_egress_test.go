package status

import (
	"encoding/json"
	"errors"
	"io/fs"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/agent"
)

// W9 rule 7 notices part 4 (a) (ops readiness r1.1.0 row 3): `amastan status` shows the management egress
// state (SIEM export, alert notices, chat, relay mail and the company sign-in leave by it) right after the
// Safe browsing line, from the same read the host agent answers GET /v1/net/mgmt-egress with (the route
// notify_path.py:176 asks). A state it cannot read shows as unreadable, never as ready.

func collectWithEgress(read func() ([]byte, error)) Report {
	return Collect("/project", "/state", Dependencies{
		LoadRuntimeEnv: func(string) (map[string]string, string) { return nil, "" },
		Exec:           func(string, ...string) ([]byte, error) { return nil, errors.New("no docker") },
		ReadFile: func(path string) ([]byte, error) {
			if path == agent.DefaultMgmtEgressState {
				return read()
			}
			return nil, fs.ErrNotExist
		},
		Statfs: func(string) (float64, error) { return 0, errors.New("no statfs") },
		NumCPU: func() int { return 1 },
		Now:    func() time.Time { return time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC) },
	})
}

func egressLine(t *testing.T, report Report) string {
	t.Helper()
	lines := strings.Split(Human(report), "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "Management egress:") {
			if i == 0 || !strings.HasPrefix(lines[i-1], "Safe browsing:") {
				t.Fatalf("the egress line must follow the Safe browsing line:\n%s", Human(report))
			}
			return line
		}
	}
	t.Fatalf("no Management egress line in:\n%s", Human(report))
	return ""
}

func TestManagementEgressStates(t *testing.T) {
	cases := []struct {
		name, file, want string
	}{
		{"ready", `{"state": "ready", "reason": null}`, "Management egress: ready"},
		{"degraded", `{"state": "degraded", "reason": "probe_failed"}`,
			"Management egress: degraded (failing; traffic still leaves, and stops if it does not recover)"},
		{"not_ready", `{"iface": null, "reason": "management_plane_closed", "state": "not_ready"}`,
			"Management egress: not ready (the management network is closed): SIEM export, alert notices, chat, relay mail and the company sign-in cannot leave"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := collectWithEgress(func() ([]byte, error) { return []byte(tc.file), nil })
			if got := egressLine(t, report); got != tc.want {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
		})
	}
}

func TestManagementEgressUnreadableIsNeverReady(t *testing.T) {
	cases := []struct {
		name string
		read func() ([]byte, error)
		want string
	}{
		{"missing", func() ([]byte, error) { return nil, fs.ErrNotExist },
			"Management egress: unreadable (the management egress state is not written)"},
		{"permission", func() ([]byte, error) { return nil, fs.ErrPermission },
			"Management egress: unreadable (the management egress state cannot be read)"},
		{"not_json", func() ([]byte, error) { return []byte("{"), nil },
			"Management egress: unreadable (the management egress state cannot be read)"},
		{"unknown_state", func() ([]byte, error) { return []byte(`{"state": "open"}`), nil },
			"Management egress: unreadable (the management egress state cannot be read)"},
		{"oversized", func() ([]byte, error) {
			return []byte(`{"state": "ready", "pad": "` + strings.Repeat("x", 70<<10) + `"}`), nil
		},
			"Management egress: unreadable (the management egress state cannot be read)"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report := collectWithEgress(tc.read)
			got := egressLine(t, report)
			if got != tc.want {
				t.Fatalf("got  %q\nwant %q", got, tc.want)
			}
			if strings.Contains(got, ": ready") || strings.Contains(got, " ok") {
				t.Fatalf("an unreadable state must never read as ready: %q", got)
			}
		})
	}
}

func TestManagementEgressIsHumanOnly(t *testing.T) {
	report := collectWithEgress(func() ([]byte, error) { return []byte(`{"state": "ready"}`), nil })
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]any
	if err := json.Unmarshal(data, &keys); err != nil {
		t.Fatal(err)
	}
	for key := range keys {
		if strings.Contains(key, "egress") {
			t.Fatalf("the --json schema (version 1) keeps its keys; found %q", key)
		}
	}
}
