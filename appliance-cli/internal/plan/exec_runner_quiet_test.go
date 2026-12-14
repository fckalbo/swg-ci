package plan

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fakePriv(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "amastan-priv")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExecRunnerQuietFoldsLastLine(t *testing.T) {
	bin := fakePriv(t, `echo progress; echo "Traceback..." >&2; echo "ModuleNotFoundError: No module named 'x'" >&2; exit 1`)
	err := (&ExecRunner{Bin: bin, Quiet: true}).Run("goblin-render-env")
	if err == nil {
		t.Fatal("want error")
	}
	want := "goblin-render-env: ModuleNotFoundError: No module named 'x': exit status 1"
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
}

func TestExecRunnerQuietSuccess(t *testing.T) {
	bin := fakePriv(t, `echo noisy; echo noisy >&2`)
	if err := (&ExecRunner{Bin: bin, Quiet: true}).Run("v"); err != nil {
		t.Fatal(err)
	}
}

func TestTailBufferKeepsEnd(t *testing.T) {
	var tb tailBuffer
	_, _ = tb.Write([]byte(strings.Repeat("a", quietTailBytes)))
	_, _ = tb.Write([]byte("\nlast line\n"))
	if len(tb.b) != quietTailBytes || lastLine(tb.b) != "last line" {
		t.Fatalf("len=%d last=%q", len(tb.b), lastLine(tb.b))
	}
}
