package osuser

import "testing"

func TestInteractiveUsesLookup(t *testing.T) {
	orig := LookupInteractive
	t.Cleanup(func() { LookupInteractive = orig })
	LookupInteractive = func() string { return `WIN11-01\Administrateur` }
	if got := Interactive(); got != `WIN11-01\Administrateur` {
		t.Fatalf("got %q", got)
	}
}

func TestInteractiveTrimsBlank(t *testing.T) {
	orig := LookupInteractive
	t.Cleanup(func() { LookupInteractive = orig })
	LookupInteractive = func() string { return "  " }
	if got := Interactive(); got != "" {
		t.Fatalf("got %q", got)
	}
}
