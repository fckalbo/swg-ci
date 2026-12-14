package console

import (
	"context"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/edition"
	"os/exec"
	"strings"
	"sync/atomic"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/status"
)

// CollectTimeout is the wall-clock limit for one console status refresh.
const CollectTimeout = 5 * time.Second

// CollectContext builds display state; ctx cancels/kills docker exec on timeout.
func CollectContext(root, stateDir string, deps Dependencies, ctx context.Context) DisplayContext {
	if ctx == nil {
		ctx = context.Background()
	}
	st := deps.Status
	st.Exec = wrapStatusExec(ctx, st.Exec, deps.HookExec)
	report := status.Collect(root, stateDir, st)
	out := DisplayContext{Report: report}

	if deps.Hostname != nil {
		out.Hostname = strings.TrimSpace(deps.Hostname())
	}
	env, _ := deps.Status.LoadRuntimeEnv(root)
	out.AdminUIURL = adminUIURL(env, report)
	out.AdminName = strings.TrimSpace(env[stackenv.AdminNameKey])
	if report.ManagementIP.Status == status.FieldOK && report.ManagementIP.Value != nil {
		out.MgmtIP = strings.TrimSpace(*report.ManagementIP.Value)
	}
	out.PackSummary = packLine(env, report)
	if ed, ok := edition.Read(); ok {
		// Release images record their edition; the layout name ("Lite") is internal
		// and read as the Lite edition on a Community appliance (rc18).
		out.PackSummary = editionLabel(ed)
	}
	goblinPath := deps.GoblinEnvPath
	if goblinPath == "" {
		goblinPath = DefaultGoblinEnvPath
	}
	goblinEnv, _ := stackenv.ParseDotenv(goblinPath) // root-only; unreadable → licence cap only
	out.Seats = seatsLine(nil, env, goblinEnv)
	return out
}

func wrapStatusExec(ctx context.Context, orig func(string, ...string) ([]byte, error), hook bool) func(string, ...string) ([]byte, error) {
	if orig == nil {
		orig = status.DefaultDependencies().Exec
	}
	return func(name string, args ...string) ([]byte, error) {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		type result struct {
			out []byte
			err error
		}
		ch := make(chan result, 1)
		go func() {
			var out []byte
			var err error
			if name == "docker" && !hook {
				out, err = exec.CommandContext(ctx, name, args...).Output()
			} else {
				out, err = orig(name, args...)
			}
			ch <- result{out, err}
		}()
		select {
		case r := <-ch:
			return r.out, r.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// ExecTracker counts concurrent in-flight status Exec calls (tests only).
type ExecTracker struct {
	running atomic.Int32
	peak    atomic.Int32
}

func (t *ExecTracker) Inc() {
	n := t.running.Add(1)
	for {
		peak := t.peak.Load()
		if n <= peak || t.peak.CompareAndSwap(peak, n) {
			break
		}
	}
}

func (t *ExecTracker) Dec() {
	t.running.Add(-1)
}

func (t *ExecTracker) Running() int32 {
	return t.running.Load()
}

func (t *ExecTracker) Peak() int32 {
	return t.peak.Load()
}
