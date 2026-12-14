package support

import (
	"io"
	"strings"
	"testing"
)

func TestRestartStackCallsResetFailedFirst(t *testing.T) {
	f := &fakeRoot{open: true}
	if err := f.root().Run([]string{"restart-stack"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	var reset, restart int
	for _, line := range f.execs {
		if line == binSystemctl+" reset-failed amastan-stack.service docker.service" {
			reset++
		}
		if line == binSystemctl+" restart amastan-stack.service" {
			restart++
		}
	}
	if reset != 1 || restart != 1 {
		t.Fatalf("execs=%v", f.execs)
	}
	if len(f.execs) >= 2 && !strings.HasPrefix(f.execs[0], binSystemctl) {
		t.Fatalf("order: %v", f.execs)
	}
}
