package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// W2-M re-review P4: disk-enrol-step must scrub inherited env like other live verbs.
func TestDiskEnrolStepScrubsInheritedEnv(t *testing.T) {
	restoreEnvAfterRun(t)
	dir := t.TempDir()
	marker := filepath.Join(dir, "marker")
	_ = os.WriteFile(marker, []byte("1\n"), 0o644)
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)

	t.Setenv("LD_PRELOAD", "/tmp/evil.so")
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", filepath.Join(dir, "evil-root"))
	// Without scrub, the inherited AMASTAN_PRIV_LIVE_ROOT would still be set when
	// runDiskEnrolStep starts. After scrub (and without the disposable marker kept
	// only via TestOverridesActive keepers), production-gated env must not leak from
	// an unsanitized parent. We assert the verb path calls ScrubProcessEnv by checking
	// LD_PRELOAD is cleared after run() handles disk-enrol-step.
	code := run([]string{"disk-enrol-step", "verify-finalized"})
	if os.Getenv("LD_PRELOAD") != "" {
		t.Fatalf("disk-enrol-step left LD_PRELOAD set (scrub missing); exit=%d", code)
	}
}

func TestDiskEnrolStepSharesScrubWithLiveVerbs(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	idx := strings.Index(text, "case priv.VerbDiskEnrolStep:")
	if idx < 0 {
		t.Fatal("VerbDiskEnrolStep branch missing")
	}
	// The branch body until the next case must call ScrubProcessEnv.
	rest := text[idx:]
	end := strings.Index(rest[1:], "\n\tcase ")
	if end < 0 {
		end = len(rest)
	} else {
		end++
	}
	branch := rest[:end]
	if !strings.Contains(branch, "ScrubProcessEnv") {
		t.Fatal("disk-enrol-step branch must call priv.ScrubProcessEnv before handling")
	}
}
