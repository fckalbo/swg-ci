package diskencrypt

import "testing"

func TestDefaultPCRsArePCR7Only(t *testing.T) {
	if len(DefaultPCRs) != 1 || DefaultPCRs[0] != "7" {
		t.Fatalf("DefaultPCRs=%v want [7]", DefaultPCRs)
	}
}

func TestResolvePCRsDefaultOff(t *testing.T) {
	t.Setenv("AMASTAN_TPM_EXTRA_PCRS", "")
	got := ResolvePCRs()
	if ClevisPCRIDs(got) != "7" {
		t.Fatalf("got %v", got)
	}
}

func TestResolvePCRsOptIn(t *testing.T) {
	t.Setenv("AMASTAN_TPM_EXTRA_PCRS", "4,9")
	got := ResolvePCRs()
	if ClevisPCRIDs(got) != "7,4,9" {
		t.Fatalf("got %v", got)
	}
}
