package priv

import "testing"

func TestValidateRuntimeValueFailMode(t *testing.T) {
	if err := ValidateRuntimeValue("FAIL_MODE", "bogus"); err == nil {
		t.Fatal("want reject")
	}
	for _, v := range []string{"open", "closed", "monitor_7d"} {
		if err := ValidateRuntimeValue("FAIL_MODE", v); err != nil {
			t.Fatal(v, err)
		}
	}
}

func TestParseRejectsBadRuntimeValue(t *testing.T) {
	if Parse(VerbRuntimeSet, []string{"FAIL_MODE=not-a-mode"}) == nil {
		t.Fatal("want parse error")
	}
	if Parse(VerbRuntimeSet, []string{"RETENTION_DAYS=-1"}) == nil {
		t.Fatal("want parse error")
	}
}
