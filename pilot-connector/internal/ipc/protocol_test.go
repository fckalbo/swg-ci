package ipc

import "testing"

func TestUnattendedJustifyIsNotAUserQuote(t *testing.T) {
	got := UnattendedJustify("corr-1")
	if got.Approved {
		t.Fatal("unattended justify must not be approved")
	}
	if got.Method != JustifyMethodAutoUnattended {
		t.Fatalf("method=%q", got.Method)
	}
	if got.Justification != "" {
		t.Fatalf("must not send a fake user quote, got %q", got.Justification)
	}
	if got.CorrelationID != "corr-1" {
		t.Fatalf("correlation=%q", got.CorrelationID)
	}
}
