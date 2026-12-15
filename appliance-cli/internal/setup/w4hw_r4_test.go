package setup

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
)

// W4-HW-a round 4 (CTO): stale AI-off must clear on a later AVX apply; every
// Setup-renderable sidecar must receive SWG_ML_DISABLED.

func TestFullApplyAVXClearsStaleSWGMLDisabled(t *testing.T) {
	// Apply on a no-AVX box writes SWG_ML_DISABLED=1; a later apply on the same
	// box after AVX appears must clear it through runtime-set (empty or 0).
	d, _, _ := fullapplyFixture(t)

	noAVX := t.TempDir()
	writeAVXFixture(t, noAVX, "fpu sse sse2 sse4_2")
	SetPreflightRootForTest(noAVX)
	t.Cleanup(ResetPreflightRootForTest)

	d.Pack = PackCommunityStandard
	d.Preflight = PreflightReport{}
	runner := &plan.FakeRunner{}
	res, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.AIBlocked {
		t.Fatal("no-AVX apply must block AI")
	}
	if got := runtimeSetValue(t, runner, "SWG_ML_DISABLED"); got != "1" {
		t.Fatalf("no-AVX apply must set SWG_ML_DISABLED=1, got %q", got)
	}

	withAVX := t.TempDir()
	writeAVXFixture(t, withAVX, "sse4_2 avx")
	SetPreflightRootForTest(withAVX)

	d.Preflight = PreflightReport{} // FullApply re-probes
	res2, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	if res2.AIBlocked {
		t.Fatal("AVX re-apply must not block AI")
	}
	got := lastRuntimeSetValue(t, runner, "SWG_ML_DISABLED")
	if isActiveMLDisabled(got) {
		t.Fatalf("after AVX re-apply, runtime SWG_ML_DISABLED must not be active; last runtime-set value %q", got)
	}
	if got != "" && got != "0" {
		t.Fatalf("clear must be explicit empty or 0 via runtime-set, got %q", got)
	}
}

func TestFullApplyWithAVXWritesClearSWGMLDisabled(t *testing.T) {
	// Replaces round-3 "omit" acceptance: with AVX, Setup must still touch the
	// key so a prior AI-off cannot stick.
	root := t.TempDir()
	writeAVXFixture(t, root, "sse4_2 avx")
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	d, _, _ := fullapplyFixture(t)
	d.Pack = PackCommunityStandard
	d.Preflight = RunPreflight()

	runner := &plan.FakeRunner{}
	res, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	if res.AIBlocked {
		t.Fatal("AVX+SSE4.2 apply must not block AI")
	}
	got := runtimeSetValue(t, runner, "SWG_ML_DISABLED")
	if isActiveMLDisabled(got) {
		t.Fatalf("with AVX, SWG_ML_DISABLED must be cleared (empty or 0), got %q", got)
	}
	if got != "" && got != "0" {
		t.Fatalf("with AVX, expect explicit clear empty/0, got %q", got)
	}
}

func lastRuntimeSetValue(t *testing.T, runner *plan.FakeRunner, key string) string {
	t.Helper()
	value, found := "", false
	for _, c := range runner.Calls {
		if c.Verb != "runtime-set" || len(c.Args) != 1 {
			continue
		}
		if k, v, ok := strings.Cut(c.Args[0], "="); ok && k == key {
			value, found = v, true
		}
	}
	if !found {
		t.Fatalf("no runtime-set for %s", key)
	}
	return value
}

func isActiveMLDisabled(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func isPlaneSidecarName(name string) bool {
	switch name {
	case "sidecar", "sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d":
		return true
	default:
		return false
	}
}
