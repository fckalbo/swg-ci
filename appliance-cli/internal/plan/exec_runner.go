package plan

import (
	"fmt"
	"os"
	"os/exec"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

// ExecRunner shells out to a fixed amastan-priv path.
type ExecRunner struct {
	Bin string
	// Quiet captures the helper's output instead of streaming it to the
	// terminal. The Setup TUI owns the screen, so stray output breaks the
	// frame; on failure the last output line is folded into the error.
	Quiet bool
}

// quietTailBytes bounds captured output (docker compose can be chatty).
const quietTailBytes = 64 << 10

type tailBuffer struct{ b []byte }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.b = append(t.b, p...)
	if over := len(t.b) - quietTailBytes; over > 0 {
		t.b = t.b[over:]
	}
	return len(p), nil
}

func lastLine(b []byte) string {
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		if l := strings.TrimSpace(lines[i]); l != "" {
			return l
		}
	}
	return ""
}

// ResolvePrivBin returns the packaged priv helper path (no PATH lookup).
func ResolvePrivBin() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_PRIV_BIN"); ok && strings.TrimSpace(p) != "" {
		return strings.TrimSpace(p)
	}
	return diskencrypt.DefaultPrivBin
}

// NewExecRunner builds a runner for live apply.
func NewExecRunner() (*ExecRunner, error) {
	bin := ResolvePrivBin()
	if _, err := os.Stat(bin); err != nil {
		return nil, fmt.Errorf("amastan-priv not found at %s", bin)
	}
	return &ExecRunner{Bin: bin}, nil
}

// Run invokes amastan-priv verb with args.
func (e *ExecRunner) Run(verb string, args ...string) error {
	if e == nil || e.Bin == "" {
		return fmt.Errorf("exec runner: no binary")
	}
	argv := append([]string{verb}, args...)
	cmd := exec.Command(e.Bin, argv...) //nolint:gosec // fixed verb allowlist
	cmd.Env = priv.CleanExecEnv()
	if !e.Quiet {
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("%s: %w", verb, err)
		}
		return nil
	}
	var out tailBuffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	if err := cmd.Run(); err != nil {
		if l := lastLine(out.b); l != "" {
			return fmt.Errorf("%s: %s: %w", verb, l, err)
		}
		return fmt.Errorf("%s: %w", verb, err)
	}
	return nil
}
