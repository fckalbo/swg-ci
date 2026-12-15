package priv

import "testing"

// W4-HW-a round 4: amastan-priv allowlist for SWG_ML_DISABLED is exactly 1 / "" / 0.

func TestRuntimeSetSWGMLDisabledAllowlist(t *testing.T) {
	for _, v := range []string{"1", "0", ""} {
		kv := "SWG_ML_DISABLED=" + v
		if err := Parse(VerbRuntimeSet, []string{kv}); err != nil {
			t.Fatalf("SWG_ML_DISABLED=%q must be allowed: %v", v, err)
		}
		if err := ValidateRuntimeValue("SWG_ML_DISABLED", v); err != nil {
			t.Fatalf("ValidateRuntimeValue(%q): %v", v, err)
		}
	}
	for _, v := range []string{"2", "true", "yes", "false", "on", "off", "01", " 1", "1\n", "1=x"} {
		if Parse(VerbRuntimeSet, []string{"SWG_ML_DISABLED=" + v}) == nil {
			t.Fatalf("SWG_ML_DISABLED=%q must be refused", v)
		}
	}
	// Any other key stays refused (including empty on a non-ML key).
	if Parse(VerbRuntimeSet, []string{"SWG_ML_DISABLEDX=1"}) == nil {
		t.Fatal("unknown key SWG_ML_DISABLEDX must be refused")
	}
	if Parse(VerbRuntimeSet, []string{"FAIL_MODE="}) == nil {
		t.Fatal("empty value on FAIL_MODE must stay refused")
	}
}
