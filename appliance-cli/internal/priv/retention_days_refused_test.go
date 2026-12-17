package priv

import (
	"strings"
	"testing"
)

// Setup no longer writes RETENTION_DAYS (nothing read it; age retention lives in
// Admin UI › Settings › Retention), so runtime-set refuses the key.
func TestRuntimeSetRefusesRetentionDays(t *testing.T) {
	err := Parse(VerbRuntimeSet, []string{"RETENTION_DAYS=90"})
	if err == nil || !strings.Contains(err.Error(), "not allowed") {
		t.Fatalf("RETENTION_DAYS=90 must be refused by the allowlist, got %v", err)
	}
}
