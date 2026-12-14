package console

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/status"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

func TestCollectContextRespectsTimeout(t *testing.T) {
	tr := &ExecTracker{}
	root := t.TempDir()
	deps := hungDeps(t, root, tr)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	CollectContext(root, "", deps, ctx)
	if time.Since(start) > 2*time.Second {
		t.Fatal("collect blocked too long after timeout")
	}
	if tr.Peak() != 1 {
		t.Fatalf("peak concurrent exec %d want 1", tr.Peak())
	}
}

func TestRefreshSingleFlightWhileCollectHung(t *testing.T) {
	tr := &ExecTracker{}
	root := t.TempDir()
	deps := hungDeps(t, root, tr)
	m := newModel(Options{Root: root, Refresh: time.Second, ColorMode: ui.ColorNone}, ui.DefaultCatalog(), DisplayContext{}, deps)

	done := make(chan struct{})
	go func() {
		_ = m.collectCmd()()
		close(done)
	}()

	waitUntil(t, 2*time.Second, func() bool { return tr.Running() > 0 })

	for i := 0; i < 30; i++ {
		nm, cmd := m.Update(refreshMsg{})
		m = nm.(model)
		if !m.collectInFlight {
			t.Fatalf("refresh %d: collectInFlight false while hung", i)
		}
		_ = cmd
	}

	if tr.Peak() > 1 {
		t.Fatalf("peak concurrent exec %d want at most 1", tr.Peak())
	}

	select {
	case <-done:
	case <-time.After(CollectTimeout + 2*time.Second):
		t.Fatal("collect did not finish")
	}
	if tr.Peak() > 1 {
		t.Fatalf("peak after finish %d", tr.Peak())
	}
}

func TestCollectTimeoutShowsStatusUnavailable(t *testing.T) {
	tr := &ExecTracker{}
	root := t.TempDir()
	deps := hungDeps(t, root, tr)
	m := newModel(Options{Root: root, ColorMode: ui.ColorNone}, ui.DefaultCatalog(), DisplayContext{}, deps)
	msg := m.collectCmd()().(collectDoneMsg)
	if !msg.timedOut {
		t.Fatal("expected timeout")
	}
	nm, _ := m.Update(msg)
	m = nm.(model)
	theme := ui.NewThemeForMode(ui.ColorNone)
	got := RenderScreen(theme, m.cat, m.ctx, m.view)
	plain := stripANSI(got)
	want := m.cat.T("console.status.unavailable")
	if !strings.Contains(plain, want) {
		t.Fatalf("missing %q in:\n%s", want, plain)
	}
}

func hungDeps(t *testing.T, root string, tr *ExecTracker) Dependencies {
	t.Helper()
	base := minimalStatusDeps(root)
	return Dependencies{
		Status: status.Dependencies{
			Now:            base.Now,
			LoadRuntimeEnv: base.LoadRuntimeEnv,
			ReadFile:       base.ReadFile,
			Statfs:         base.Statfs,
			NumCPU:         base.NumCPU,
			Exec: func(name string, args ...string) ([]byte, error) {
				if name != "docker" {
					return nil, errors.New("unexpected exec " + name)
				}
				tr.Inc()
				defer tr.Dec()
				time.Sleep(24 * time.Hour)
				return nil, nil
			},
		},
		Hostname: func() string { return "fixture-host" },
		HookExec: true,
	}
}

func minimalStatusDeps(root string) status.Dependencies {
	now := time.Date(2026, 11, 9, 12, 0, 0, 0, time.UTC)
	return status.Dependencies{
		Now: func() time.Time { return now },
		LoadRuntimeEnv: func(string) (map[string]string, string) {
			return map[string]string{
				"SWG_LAYOUT":  "standard",
				"SWG_MGMT_IP": "192.0.2.10",
				"SWG_DATA_IP": "198.51.100.10",
			}, root + "/runtime.env"
		},
		ReadFile: func(path string) ([]byte, error) {
			if path == "/proc/uptime" {
				return []byte("100 0\n"), nil
			}
			return nil, errors.New("not found")
		},
		Statfs: func(string) (float64, error) { return 5, nil },
		NumCPU: func() int { return 4 },
	}
}

func waitUntil(t *testing.T, timeout time.Duration, fn func() bool) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if fn() {
			return
		}
		time.Sleep(time.Millisecond)
	}
	t.Fatal("condition not met")
}
