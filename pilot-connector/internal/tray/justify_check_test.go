package tray

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/decision"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// Round 3 (review P4): the tray checks the reason with the agent's own cleaning. A reason that
// looks long enough in the browser but cleans to fewer than 3 characters ("a\x00b") is refused
// in plain words before it reaches the service, instead of being denied there silently.
func TestCheckJustifyReplyTooShortOnceCleaned(t *testing.T) {
	for _, raw := range []string{"a\x00b", "‮ok‬", "  \t\n ", "x\x07\x1b"} {
		_, msg := checkJustifyReply(ipc.JustifyResp{CorrelationID: "corr-1", Approved: true, Justification: raw})
		if msg == "" {
			t.Fatalf("%q: want a plain refusal", raw)
		}
		if !strings.Contains(msg, "at least 3") || !strings.Contains(msg, "deny") {
			t.Fatalf("%q: refusal not in plain words: %q", raw, msg)
		}
	}
}

func TestCheckJustifyReplySendsTheCleanedReason(t *testing.T) {
	got, msg := checkJustifyReply(ipc.JustifyResp{CorrelationID: "corr-1", Approved: true, Justification: " Board\npack‮ "})
	if msg != "" {
		t.Fatalf("unexpected refusal %q", msg)
	}
	if got.Justification != "Board pack" || got.Justification != decision.SanitizeJustification(" Board\npack‮ ") {
		t.Fatalf("justification=%q", got.Justification)
	}
}

func TestCheckJustifyReplyDenyNeedsNoReason(t *testing.T) {
	got, msg := checkJustifyReply(ipc.JustifyResp{CorrelationID: "corr-1", Approved: false, Justification: "\x00"})
	if msg != "" || got.Approved || got.Justification != "" {
		t.Fatalf("deny must pass with no reason: %+v %q", got, msg)
	}
}

// The tray and the agent use one floor.
func TestTrayAndAgentShareTheMinimum(t *testing.T) {
	if decision.MinJustificationRunes != 3 {
		t.Fatalf("MinJustificationRunes=%d", decision.MinJustificationRunes)
	}
}
