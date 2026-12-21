package dlp

import (
	"bytes"
	"context"
	"errors"
	"log"
	"os"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/decision"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

type justifyPolicy struct {
	justified []string
	err       error
}

func (p *justifyPolicy) FetchDesiredState(context.Context, string) (domain.DesiredState, error) {
	return domain.DesiredState{}, nil
}
func (p *justifyPolicy) AckDesiredState(context.Context, string, domain.TelemetrySummary) error {
	return nil
}
func (p *justifyPolicy) Heartbeat(context.Context, string, domain.TelemetrySummary) error {
	return nil
}
func (p *justifyPolicy) PostDLPEvents(context.Context, string, []domain.DLPEvent) (int, error) {
	return 0, nil
}
func (p *justifyPolicy) PostDLPEventsFull(_ context.Context, _ string, events []domain.DLPEvent) (domain.DLPEventsResponse, error) {
	return domain.DLPEventsResponse{
		Accepted:  len(events),
		Decisions: []domain.DLPDecision{{CorrelationID: "corr-justify-1", Verdict: "allow", PolicyAction: "justify"}},
	}, nil
}
func (p *justifyPolicy) PostDLPJustify(_ context.Context, _ string, _ string, justification string) error {
	p.justified = append(p.justified, justification)
	return p.err
}
func (p *justifyPolicy) PostDLPDecisionOutcomes(context.Context, string, []domain.DLPDecisionOutcome) error {
	return nil
}

// getter (the PolicyClientGetter stub) is shared with engine_spool_test.go.

// AG-03: the appliance receives what the user typed in the tray (cleaned), not "user_justified",
// and the agent log never carries the reason.
func TestFlushPostsTheUserReason(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	if err := dlp.AppendSpoolV2("tok", dlp.Event{Path: `C:\x\salaries.xlsx`, DestClass: "usb", Action: "copy"}); err != nil {
		t.Fatal(err)
	}
	pol := &justifyPolicy{}
	e := NewEngine(nil, getter{pol})
	e.policy = domain.DLPPolicy{Enforce: true}
	const secret = "Board pack for Monday\nsecret-detail"
	e.SetPrompt(func(context.Context, decision.JustifyRequest) (decision.JustifyResponse, error) {
		return decision.JustifyResponse{Justification: secret, Approved: true, Method: "dashboard"}, nil
	})

	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)

	if _, err := e.Flush(context.Background(), "tok"); err != nil {
		t.Fatal(err)
	}
	if len(pol.justified) != 1 || pol.justified[0] != "Board pack for Monday secret-detail" {
		t.Fatalf("justify posted %q", pol.justified)
	}
	if strings.Contains(logs.String(), "secret-detail") {
		t.Fatalf("the reason was written to the agent log: %s", logs.String())
	}
}

// A refused post (the appliance's 422 can echo the input) is logged without its body.
func TestFlushJustifyErrorDoesNotLogTheReason(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	if err := dlp.AppendSpoolV2("tok", dlp.Event{Path: `C:\x\a.docx`, DestClass: "usb", Action: "copy"}); err != nil {
		t.Fatal(err)
	}
	pol := &justifyPolicy{err: errors.New(`HTTP 422: {"detail":[{"input":"secret-detail"}]}`)}
	e := NewEngine(nil, getter{pol})
	e.policy = domain.DLPPolicy{Enforce: true}
	e.SetPrompt(func(context.Context, decision.JustifyRequest) (decision.JustifyResponse, error) {
		return decision.JustifyResponse{Justification: "secret-detail", Approved: true}, nil
	})
	var logs bytes.Buffer
	log.SetOutput(&logs)
	defer log.SetOutput(os.Stderr)
	if _, err := e.Flush(context.Background(), "tok"); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(logs.String(), "secret-detail") || !strings.Contains(logs.String(), "HTTP 422") {
		t.Fatalf("log: %s", logs.String())
	}
}
