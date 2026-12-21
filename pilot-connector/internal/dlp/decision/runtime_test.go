package decision

import (
	"context"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

func TestLocalMatrixAction(t *testing.T) {
	if got := LocalMatrixAction(nil, "Restricted", "endpoint", true); got != "block" {
		t.Fatalf("got %s", got)
	}
	if got := LocalMatrixAction(nil, "Public", "endpoint", false); got != "log" {
		t.Fatalf("got %s", got)
	}
}

func TestApplyDecisionsBlock(t *testing.T) {
	rt := New(nil)
	applied := rt.ApplyDecisions(context.Background(), []domain.DLPDecision{
		{CorrelationID: "c1", Verdict: "block", PolicyAction: "block"},
	}, true)
	if len(applied) != 1 || !applied[0].Blocked {
		t.Fatalf("%#v", applied)
	}
}

func TestApplyDecisionsJustify(t *testing.T) {
	rt := New(func(ctx context.Context, req JustifyRequest) (JustifyResponse, error) {
		return JustifyResponse{Justification: "need", Approved: true}, nil
	})
	applied := rt.ApplyDecisions(context.Background(), []domain.DLPDecision{
		{CorrelationID: "c2", Verdict: "allow", PolicyAction: "justify"},
	}, true)
	if !applied[0].Justified {
		t.Fatalf("%#v", applied)
	}
}

func TestApplyDecisionsJustifyAutoUnattended(t *testing.T) {
	rt := New(func(ctx context.Context, req JustifyRequest) (JustifyResponse, error) {
		return JustifyResponse{Approved: false, Method: "auto_unattended"}, nil
	})
	applied := rt.ApplyDecisions(context.Background(), []domain.DLPDecision{
		{CorrelationID: "c3", Verdict: "allow", PolicyAction: "justify"},
	}, true)
	if applied[0].Justified {
		t.Fatalf("auto_unattended must not count as a user justification: %#v", applied)
	}
	if !applied[0].Blocked {
		t.Fatalf("auto_unattended must block until a real dialog exists: %#v", applied)
	}
	if applied[0].Note != "auto_unattended" {
		t.Fatalf("note=%q", applied[0].Note)
	}
	if LocalAction(applied[0]) != "blocked" {
		t.Fatalf("local_action=%s", LocalAction(applied[0]))
	}
}

func TestLocalActionMapping(t *testing.T) {
	if LocalAction(Applied{Justified: true, Note: "justified"}) != "justified" {
		t.Fatal("justified")
	}
	if LocalAction(Applied{Blocked: true, Note: "auto_unattended"}) != "blocked" {
		t.Fatal("auto_unattended")
	}
	if LocalAction(Applied{Note: "visibility_only"}) != "spooled" {
		t.Fatal("spooled")
	}
	if LocalAction(Applied{Note: "allow_or_log"}) != "allowed" {
		t.Fatal("allowed")
	}
}

// AG-03: the reason the user typed must reach the appliance, not a fixed "user_justified".
func TestApplyDecisionsJustifyCarriesTheUserReason(t *testing.T) {
	rt := New(func(ctx context.Context, req JustifyRequest) (JustifyResponse, error) {
		return JustifyResponse{Justification: "  Quarterly report\tfor the auditor\r\n", Approved: true, Method: "dashboard"}, nil
	})
	applied := rt.ApplyDecisions(context.Background(), []domain.DLPDecision{
		{CorrelationID: "corr-0001", Verdict: "allow", PolicyAction: "justify"},
	}, true)
	if !applied[0].Justified {
		t.Fatalf("%#v", applied)
	}
	if applied[0].Justification != "Quarterly report for the auditor" {
		t.Fatalf("justification=%q", applied[0].Justification)
	}
}

func TestSanitizeJustification(t *testing.T) {
	long := strings.Repeat("é", MaxJustificationRunes+50)
	for _, tc := range []struct{ in, want string }{
		{"ok reason", "ok reason"},
		{"line1\nline2\x00\x07end", "line1 line2end"},
		{"bidi ‮spoof‬ here", "bidi spoof here"},
		{"   ", ""},
		{long, strings.Repeat("é", MaxJustificationRunes)},
	} {
		got := SanitizeJustification(tc.in)
		if got != tc.want {
			t.Fatalf("SanitizeJustification(%q)=%q want %q", tc.in, got, tc.want)
		}
		if !utf8.ValidString(got) {
			t.Fatalf("invalid UTF-8 after cap: %q", got)
		}
	}
}

// The appliance refuses a reason shorter than 3 characters (JustifyBody min_length=3): a reason
// that is empty or too short once cleaned is not a justification.
func TestApplyDecisionsJustifyTooShortIsDenied(t *testing.T) {
	rt := New(func(ctx context.Context, req JustifyRequest) (JustifyResponse, error) {
		return JustifyResponse{Justification: "\x01k\n", Approved: true}, nil
	})
	applied := rt.ApplyDecisions(context.Background(), []domain.DLPDecision{
		{CorrelationID: "corr-0002", Verdict: "allow", PolicyAction: "justify"},
	}, true)
	if applied[0].Justified || !applied[0].Blocked || applied[0].Note != "justify_denied" {
		t.Fatalf("%#v", applied)
	}
}
