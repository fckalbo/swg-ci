package activity

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// AG-T06, AG-T07, AG-T13 and the quarantine rule (design §3.6 "Spool").

// AG-T06: the spool is capped; when full the oldest program rows go first, then file rows; the
// drop is counted; the DLP spool is not touched.
func TestSpoolCapDropsOldestProgramRowsFirst(t *testing.T) {
	g := newRig(t)
	g.s.cfg.SpoolCap = 6 << 10
	dlp := filepath.Join(g.dir, "dlp-spool.v3.enc")
	if err := os.WriteFile(dlp, []byte("dlp records"), 0o600); err != nil {
		t.Fatal(err)
	}
	g.collecting()
	g.emit(usb("first.xlsx"))
	for i := 0; i < 40; i++ {
		g.emit(prog(fmt.Sprintf(`%%PROGRAMFILES%%\Example\p%02d.exe`, i)))
		g.clock.Add(time.Second)
	}
	g.clock.Add(11 * time.Minute)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	st, err := os.Stat(g.spoolPath())
	if err != nil {
		t.Fatal(err)
	}
	if st.Size() > g.s.cfg.SpoolCap {
		t.Fatalf("spool %d bytes over the %d cap", st.Size(), g.s.cfg.SpoolCap)
	}
	if c := g.s.Counters(); c.DroppedFull == 0 {
		t.Fatalf("dropped_full %+v", c)
	}
	got := g.flushAll(&fakePoster{})
	if len(got) == 0 || len(got) >= 41 {
		t.Fatalf("%d rows kept", len(got))
	}
	sawFile, newest := false, false
	for _, e := range got {
		if e.File != nil && e.File.Name == "first.xlsx" {
			sawFile = true
		}
		if e.Program != nil && e.Program.Name == "p39.exe" {
			newest = true
		}
		if e.Program != nil && e.Program.Name == "p00.exe" {
			t.Fatal("the oldest program row was kept while newer ones were dropped")
		}
	}
	if !sawFile || !newest {
		t.Fatalf("file row kept=%v newest program kept=%v: program rows must go first, oldest first", sawFile, newest)
	}
	if raw, _ := os.ReadFile(dlp); string(raw) != "dlp records" {
		t.Fatal("the DLP spool was touched")
	}
}

func TestTheDefaultSpoolCapIsTenMiB(t *testing.T) {
	if DefaultSpoolCap != 10<<20 || QuarantineCap != 1<<20 {
		t.Fatalf("caps %d / %d", DefaultSpoolCap, QuarantineCap)
	}
}

// AG-T07: rows older than the box retention are dropped at append and at flush, and counted. The
// PC never keeps personal data longer than the box.
func TestRowsOlderThanTheRetentionAreDropped(t *testing.T) {
	g := newRig(t)
	g.collecting()
	late := prog(`%PROGRAMFILES%\Example\late.exe`)
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(11 * time.Minute)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	// An event that reaches the agent 31 days after it happened (a source's late delivery).
	late.At = g.clock.Now().Add(-31 * 24 * time.Hour)
	g.src.sink(late)
	// The appliance is unreachable for 31 days: the spooled row ages out at flush.
	g.clock.Add(31 * 24 * time.Hour)
	p := &fakePoster{}
	if err := g.s.Flush(context.Background(), p, "tok"); err != nil {
		t.Fatal(err)
	}
	if len(p.events()) != 0 {
		t.Fatalf("aged rows sent: %+v", p.events())
	}
	if c := g.s.Counters(); c.DroppedAge != 2 {
		t.Fatalf("dropped_age %d, want 2 (one at append, one at flush)", c.DroppedAge)
	}
	if g.spoolExists() {
		if raw, _ := os.ReadFile(g.spoolPath()); len(raw) > 0 {
			t.Fatal("the aged row is still in the spool")
		}
	}
}

// AG-T13: a new service start opens the spool the old one wrote, with the device key. The key is
// not derived from the device token, so a token renewal or a CA update loses nothing.
func TestSpoolOpensAfterAServiceRestart(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(11 * time.Minute)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	if !g.spoolExists() {
		t.Fatal("no spool")
	}
	raw, _ := os.ReadFile(g.spoolPath())
	if bytes.Contains(raw, []byte("a.exe")) || bytes.Contains(raw, []byte(sidOne)) {
		t.Fatal("the spool holds clear text")
	}
	g.s = g.open() // service restart
	g.collecting()
	p := &fakePoster{}
	got := g.flushAll(p)
	if len(got) != 1 || got[0].Program.Name != "a.exe" {
		t.Fatalf("rows after restart %+v", got)
	}
}

// AG-01 for this spool: a record that cannot be opened goes to a quarantine (capped at 1 MiB),
// never deleted, and the rest still flush.
func TestAnUnreadableRecordIsQuarantinedAndTheRestFlush(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(11 * time.Minute)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	f, err := os.OpenFile(g.spoolPath(), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	junk := []byte("this is not a sealed record")
	frame := append([]byte{0, 0, 0, byte(len(junk))}, junk...)
	if _, err := f.Write(frame); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	got := g.flushAll(&fakePoster{})
	if len(got) != 1 {
		t.Fatalf("rows %+v", got)
	}
	q, err := os.ReadFile(filepath.Join(g.dir, QuarantineFile))
	if err != nil || !strings.Contains(string(q), string(junk)) {
		t.Fatalf("quarantine %q %v", q, err)
	}
}

// The spool folder and file are private (0700 / 0600), like the DLP spool.
func TestTheSpoolIsPrivate(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(11 * time.Minute)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	st, err := os.Stat(g.spoolPath())
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm()&0o077 != 0 {
		t.Fatalf("spool mode %v", st.Mode().Perm())
	}
}
