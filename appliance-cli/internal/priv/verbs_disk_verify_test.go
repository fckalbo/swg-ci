package priv

import "testing"

func TestDiskEnrolStepRejectsUnknownStep(t *testing.T) {
	if Parse(VerbDiskEnrolStep, []string{"no-such-step"}) == nil {
		t.Fatal("unknown disk enrol step must be refused at parse")
	}
}
