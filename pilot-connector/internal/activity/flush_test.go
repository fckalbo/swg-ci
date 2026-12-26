package activity

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// AG-T16 and the flush rules (design §3.6 "Rate limits", §3.7).

// AG-T16: a failed post commits nothing, and the re-send carries the same event_id and seq.
func TestAFailedPostCommitsNothingAndTheResendKeepsTheIDs(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.emit(usb("b.xlsx"))
	g.clock.Add(11 * time.Minute)
	p := &fakePoster{err: fmt.Errorf("connection reset")}
	if err := g.s.Flush(context.Background(), p, "tok"); err == nil {
		t.Fatal("a failed post must be reported")
	}
	first := p.events()
	p.err = nil
	g.clock.Add(11 * time.Second)
	if err := g.s.Flush(context.Background(), p, "tok"); err != nil {
		t.Fatal(err)
	}
	second := p.events()[len(first):]
	if len(first) != 2 || len(second) != 2 {
		t.Fatalf("first %d second %d", len(first), len(second))
	}
	for i := range first {
		if first[i].EventID != second[i].EventID || first[i].Seq != second[i].Seq {
			t.Fatalf("re-send changed %s/%d to %s/%d", first[i].EventID, first[i].Seq, second[i].EventID, second[i].Seq)
		}
	}
	g.clock.Add(11 * time.Second)
	if err := g.s.Flush(context.Background(), p, "tok"); err != nil {
		t.Fatal(err)
	}
	if len(p.events()) != 4 {
		t.Fatal("rows sent and accepted were sent again")
	}
}

// Duplicates and refused_not_enabled are settled too: they are not sent again.
func TestDuplicatesAndRefusedAreSettled(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.emit(prog(`%PROGRAMFILES%\Example\b.exe`))
	g.emit(prog(`%PROGRAMFILES%\Example\c.exe`))
	p := &fakePoster{answer: func(b domain.ActivityBatch) domain.ActivityAnswer {
		return domain.ActivityAnswer{Accepted: 1, Duplicates: 1, RefusedNotEnabled: len(b.Events) - 2}
	}}
	got := g.flushAll(p)
	if len(got) != 3 || len(p.batches) != 1 {
		t.Fatalf("%d rows in %d batches", len(got), len(p.batches))
	}
}

// An answer that does not account for every event sent commits nothing.
func TestAnAnswerThatDoesNotAddUpCommitsNothing(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.emit(prog(`%PROGRAMFILES%\Example\b.exe`))
	g.clock.Add(11 * time.Minute)
	p := &fakePoster{answer: func(domain.ActivityBatch) domain.ActivityAnswer { return domain.ActivityAnswer{Accepted: 1} }}
	if err := g.s.Flush(context.Background(), p, "tok"); err == nil {
		t.Fatal("an answer that does not add up must be reported")
	}
	p.answer = nil
	g.clock.Add(11 * time.Second)
	if err := g.s.Flush(context.Background(), p, "tok"); err != nil {
		t.Fatal(err)
	}
	if len(p.batches) != 2 || len(p.batches[1].Events) != 2 {
		t.Fatalf("batches %+v", p.batches)
	}
}

// One batch per flush, at most 200 events and 256 KiB, at most one batch per 10 s.
func TestBatchesRespectTheLimits(t *testing.T) {
	g := newRig(t)
	g.collecting()
	for i := 0; i < 450; i++ {
		r := prog(fmt.Sprintf(`%%PROGRAMFILES%%\Many\p%04d.exe`, i))
		r.Program.Publisher = string(make([]byte, 0)) + fmt.Sprintf("%0900d", i) // about 1 KiB a row
		g.emit(r)
	}
	g.clock.Add(11 * time.Minute)
	p := &fakePoster{}
	if err := g.s.Flush(context.Background(), p, "tok"); err != nil {
		t.Fatal(err)
	}
	if err := g.s.Flush(context.Background(), p, "tok"); err != nil {
		t.Fatal(err)
	}
	if len(p.batches) != 1 {
		t.Fatalf("%d batches within 10 s, want 1", len(p.batches))
	}
	raw, _ := json.Marshal(p.batches[0])
	if n := len(p.batches[0].Events); n == 0 || n > MaxBatchEvents || len(raw) > MaxBatchBytes {
		t.Fatalf("batch of %d events, %d bytes", n, len(raw))
	}
	b := p.batches[0]
	if b.V != 1 || b.BootID == "" || b.SentAt != "2027-01-12T09:11:00.000Z" {
		t.Fatalf("batch header %+v", b)
	}
	got := g.flushAll(p)
	if len(got) != 450 {
		t.Fatalf("%d rows sent in all, want 450", len(got))
	}
}

// 429 with Retry-After: the spool is kept and nothing is posted before the time it gave.
func TestRetryAfterIsHonoured(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(11 * time.Minute)
	p := &fakePoster{err: &domain.ActivityPostError{Status: 429, RetryAfter: 5 * time.Minute}}
	_ = g.s.Flush(context.Background(), p, "tok")
	p.err = nil
	g.clock.Add(4 * time.Minute)
	_ = g.s.Flush(context.Background(), p, "tok")
	if len(p.batches) != 1 {
		t.Fatalf("posted before Retry-After: %d batches", len(p.batches))
	}
	g.clock.Add(2 * time.Minute)
	if err := g.s.Flush(context.Background(), p, "tok"); err != nil {
		t.Fatal(err)
	}
	if len(p.events()) != 2 {
		t.Fatalf("rows %d", len(p.events()))
	}
}

// 403 ACTIVITY_OFF keeps the spool: the PC deletes it when its own desired state reads off, it
// does not take the appliance's word on one request for it.
func TestOffAnswerKeepsTheSpoolUntilTheDesiredStateSaysOff(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(11 * time.Minute)
	p := &fakePoster{err: &domain.ActivityPostError{Status: 403, Code: "ACTIVITY_OFF"}}
	_ = g.s.Flush(context.Background(), p, "tok")
	if !g.spoolExists() {
		t.Fatal("the spool was deleted on one 403")
	}
	rep := g.apply(offPolicy)
	if g.spoolExists() || rep.Sensor.DeletedOnOff != 1 {
		t.Fatalf("off did not delete the spool: %+v", rep.Sensor)
	}
}

// Rows are sent with the token the caller gives: after a re-enrol or a token renewal the rows
// collected before still flush (frozen point "token persistence", design §3.9).
func TestRowsFlushWithTheCurrentTokenAfterARenewal(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(11 * time.Minute)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	g.s = g.open()
	g.collecting()
	p := &fakePoster{}
	if err := g.s.Flush(context.Background(), p, "renewed-token"); err != nil {
		t.Fatal(err)
	}
	if len(p.events()) != 1 || p.tokens[0] != "renewed-token" {
		t.Fatalf("rows %d tokens %v", len(p.events()), p.tokens)
	}
}

// The batch carries the sensor counters.
func TestTheBatchCarriesTheCounters(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.src.killedByHand()
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	p := &fakePoster{}
	g.flushAll(p)
	if len(p.batches) == 0 || p.batches[0].Sensor.SourceRestarts != 1 {
		t.Fatalf("batch sensor %+v", p.batches)
	}
}
