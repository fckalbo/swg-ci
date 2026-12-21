package dlp

import (
	"bytes"
	"context"
	"errors"
	"sort"
	"strings"
	"sync"
	"testing"

	legacydlp "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

func fakeDPAPI(t *testing.T) {
	t.Helper()
	identity.SetProtectorsForTest(
		func(plain []byte) ([]byte, error) { return append([]byte("DPAPI:"), plain...), nil },
		func(blob []byte) ([]byte, error) {
			if !bytes.HasPrefix(blob, []byte("DPAPI:")) {
				return nil, errors.New("bad DPAPI blob")
			}
			return blob[len("DPAPI:"):], nil
		},
	)
	t.Cleanup(identity.ClearProtectorsForTest)
}

// recordingClient records the DLP events it was sent. duringPost runs inside the POST.
type recordingClient struct {
	mu         sync.Mutex
	sent       []string
	duringPost func()
}

func (c *recordingClient) FetchDesiredState(context.Context, string) (domain.DesiredState, error) {
	return domain.DesiredState{}, nil
}
func (c *recordingClient) AckDesiredState(context.Context, string, domain.TelemetrySummary) error {
	return nil
}
func (c *recordingClient) Heartbeat(context.Context, string, domain.TelemetrySummary) error {
	return nil
}
func (c *recordingClient) PostDLPEvents(ctx context.Context, tok string, evs []domain.DLPEvent) (int, error) {
	r, err := c.PostDLPEventsFull(ctx, tok, evs)
	return r.Accepted, err
}
func (c *recordingClient) PostDLPEventsFull(_ context.Context, _ string, evs []domain.DLPEvent) (domain.DLPEventsResponse, error) {
	c.mu.Lock()
	for _, ev := range evs {
		c.sent = append(c.sent, ev.FileName)
	}
	hook := c.duringPost
	c.duringPost = nil
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
	return domain.DLPEventsResponse{Accepted: len(evs)}, nil
}
func (c *recordingClient) PostDLPJustify(context.Context, string, string, string) error { return nil }
func (c *recordingClient) PostDLPDecisionOutcomes(context.Context, string, []domain.DLPDecisionOutcome) error {
	return nil
}
func (c *recordingClient) names() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := append([]string(nil), c.sent...)
	sort.Strings(out)
	return strings.Join(out, ",")
}

type getter struct{ c ports.PolicyClient }

func (g getter) Get() ports.PolicyClient { return g.c }

func newTestEngine(c ports.PolicyClient) *Engine {
	return NewEngine(identity.NewStore(), getter{c})
}

// AG-01 through the service path: reconcile refreshes the token before the flush, so the flush
// runs with the new token. Every event spooled under the old token must still be sent.
func TestEngineFlushSendsEventsSpooledUnderThePreviousToken(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	for _, n := range []string{"a.docx", "b.docx"} {
		if err := legacydlp.AppendSpoolV2("tok-old", legacydlp.Event{Path: `C:\u\` + n, FileName: n}); err != nil {
			t.Fatal(err)
		}
	}
	c := &recordingClient{}
	e := newTestEngine(c)
	n, err := e.Flush(context.Background(), "tok-new")
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 || c.names() != "a.docx,b.docx" {
		t.Fatalf("flush with the renewed token accepted %d, sent %q; want both events", n, c.names())
	}
}

// AG-02 through the service path: an event the sensors record while Flush is posting (or while
// it waits on justify prompts) stays in the spool for the next flush.
func TestEngineFlushKeepsEventRecordedDuringFlush(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	if err := legacydlp.AppendSpoolV2("tok", legacydlp.Event{Path: `C:\u\first.docx`, FileName: "first.docx"}); err != nil {
		t.Fatal(err)
	}
	c := &recordingClient{duringPost: func() {
		if err := legacydlp.AppendSpoolV2("tok", legacydlp.Event{Path: `C:\u\late.docx`, FileName: "late.docx"}); err != nil {
			t.Error(err)
		}
	}}
	e := newTestEngine(c)
	if _, err := e.Flush(context.Background(), "tok"); err != nil {
		t.Fatal(err)
	}
	left, err := legacydlp.LoadSpoolV2("tok")
	if err != nil {
		t.Fatal(err)
	}
	if len(left) != 1 || left[0].FileName != "late.docx" {
		t.Fatalf("after the flush the spool holds %d events, want only late.docx", len(left))
	}
	if _, err := e.Flush(context.Background(), "tok"); err != nil {
		t.Fatal(err)
	}
	if c.names() != "first.docx,late.docx" {
		t.Fatalf("server received %q, want each event once", c.names())
	}
}

// Round 2: the service does not flush while the CLI (or another flush) holds the PC-wide lock.
func TestEngineFlushWaitsForTheFlushLock(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	if err := legacydlp.AppendSpoolV2("tok", legacydlp.Event{FileName: "a.docx"}); err != nil {
		t.Fatal(err)
	}
	unlock, err := legacydlp.LockFlush()
	if err != nil {
		t.Fatal(err)
	}
	c := &recordingClient{}
	e := newTestEngine(c)
	if _, err := e.Flush(context.Background(), "tok"); !errors.Is(err, legacydlp.ErrFlushBusy) {
		t.Fatalf("flush while locked: %v, want ErrFlushBusy", err)
	}
	if c.names() != "" {
		t.Fatalf("nothing may be sent while another flush runs, sent %q", c.names())
	}
	unlock()
	if n, err := e.Flush(context.Background(), "tok"); err != nil || n != 1 || c.names() != "a.docx" {
		t.Fatalf("flush after release: n=%d err=%v sent=%q", n, err, c.names())
	}
}
