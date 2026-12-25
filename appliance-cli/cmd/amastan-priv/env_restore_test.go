package main

// W9 item 7 rebase round, Q-PRIV-TMP (RULINGS (CTO) W9 ITEM 7 REBASE ROUND): run() calls
// priv.ScrubProcessEnv, which resets PATH and unsets the rest of the inherited environment (TMPDIR
// among it) for the whole test process, so every later test put its temporary files in /tmp and
// lost cosign from PATH. A test (or rig) that calls run() calls restoreEnvAfterRun first: the
// environment the test binary started with is put back when it ends.

import (
	"os"
	"strings"
	"testing"
)

// privStartEnv is the process environment when the test binary starts (before any test runs).
var privStartEnv = os.Environ()

func restoreEnvAfterRun(t *testing.T) {
	t.Helper()
	// Registered first, so it runs last: after the test's own t.Setenv restores.
	t.Cleanup(func() {
		os.Clearenv()
		for _, kv := range privStartEnv {
			if k, v, ok := strings.Cut(kv, "="); ok && k != "" {
				_ = os.Setenv(k, v)
			}
		}
	})
}
