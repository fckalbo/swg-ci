package activity

import (
	"fmt"
	"testing"
	"time"
)

// AG-T05: collapse (10 minutes), storm mode (more than 30 starts of one program in 60 s), hourly
// caps (600 program rows, 1,000 file rows) and their summary rows (design §3.6).

func TestSameProgramWithinTenMinutesIsOneRow(t *testing.T) {
	g := newRig(t)
	g.collecting()
	for i := 0; i < 3; i++ {
		g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
		g.clock.Add(2 * time.Minute)
	}
	got := g.flushAll(&fakePoster{})
	if len(got) != 1 || got[0].Count != 3 || got[0].Storm {
		t.Fatalf("rows %+v", got)
	}
	if got[0].OccurredAt != "2027-01-12T09:00:00.000Z" || got[0].LastAt != "2027-01-12T09:04:00.000Z" {
		t.Fatalf("occurred %s last %s", got[0].OccurredAt, got[0].LastAt)
	}
}

func TestTheSameProgramAfterTenMinutesIsANewRow(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(10*time.Minute + time.Second)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	got := g.flushAll(&fakePoster{})
	if len(got) != 2 || got[0].Count != 1 || got[1].Count != 1 {
		t.Fatalf("rows %+v", got)
	}
	if got[0].EventID == got[1].EventID || got[1].Seq <= got[0].Seq {
		t.Fatalf("ids %s %s seq %d %d", got[0].EventID, got[1].EventID, got[0].Seq, got[1].Seq)
	}
}

func TestSameFileToTheSameDestinationIsOneRow(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(usb("q4.xlsx"))
	g.emit(usb("q4.xlsx"))
	other := usb("q4.xlsx")
	other.Kind = KindFileSync
	other.File.DestClass, other.File.DestLabel, other.File.Path = "sync_folder", "OneDrive", `%USERPROFILE%\OneDrive\q4.xlsx`
	g.emit(other)
	got := g.flushAll(&fakePoster{})
	if len(got) != 2 {
		t.Fatalf("rows %+v", got)
	}
}

func TestAProgramStartedInAStormIsOneSummaryRow(t *testing.T) {
	g := newRig(t)
	g.collecting()
	for i := 0; i < 100; i++ {
		g.emit(prog(`%PROGRAMFILES%\Tools\cl.exe`))
		g.clock.Add(200 * time.Millisecond)
	}
	g.emit(prog(`%PROGRAMFILES%\Example\word.exe`))
	got := g.flushAll(&fakePoster{})
	var storm, other int
	total := 0
	for _, e := range got {
		if e.Program.Name == "cl.exe" {
			total += e.Count
			if e.Storm {
				storm++
			}
		} else {
			other++
		}
	}
	if total != 100 || storm != 1 || other != 1 || len(got) > 3 {
		t.Fatalf("rows %d (storm rows %d, cl.exe starts %d, others %d): %+v", len(got), storm, total, other, got)
	}
	if c := g.s.Counters(); c.StormCollapsed == 0 {
		t.Fatalf("storm_collapsed %+v", c)
	}
}

func TestHourlyCapTurnsTheRestIntoSummaryRows(t *testing.T) {
	g := newRig(t)
	g.collecting()
	for i := 0; i < MaxProgramRowsPerHour+50; i++ {
		g.emit(prog(fmt.Sprintf(`%%PROGRAMFILES%%\Many\p%04d.exe`, i)))
	}
	for i := 0; i < 50; i++ { // the same program again, still over the cap: one summary row
		g.emit(prog(`%PROGRAMFILES%\Many\p9999.exe`))
	}
	g.clock.Add(time.Hour)
	g.apply(policyJSON([]string{sidOne}, nil, 1))
	got := g.flushAll(&fakePoster{})
	itemised, summary, count := 0, 0, 0
	for _, e := range got {
		count += e.Count
		if e.Storm {
			summary++
		} else {
			itemised++
		}
	}
	if itemised != MaxProgramRowsPerHour || count != MaxProgramRowsPerHour+100 || summary != 51 {
		t.Fatalf("itemised %d summary %d starts %d", itemised, summary, count)
	}
}

func TestFileRowsHaveTheirOwnHourlyCap(t *testing.T) {
	g := newRig(t)
	g.collecting()
	for i := 0; i < MaxFileRowsPerHour+10; i++ {
		g.emit(usb(fmt.Sprintf("f%05d.txt", i)))
	}
	got := g.flushAll(&fakePoster{})
	itemised, summary, count := 0, 0, 0
	for _, e := range got {
		count += e.Count
		if e.Storm {
			summary++
		} else {
			itemised++
		}
	}
	if itemised != MaxFileRowsPerHour || summary != 1 || count != MaxFileRowsPerHour+10 {
		t.Fatalf("itemised %d summary %d files %d", itemised, summary, count)
	}
}

// A row whose window closed is spooled, not overwritten, when the same program starts again before
// the next tick.
func TestAClosedRowIsKeptWhenTheSameProgramStartsBeforeTheNextTick(t *testing.T) {
	g := newRig(t)
	g.collecting()
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	g.clock.Add(10*time.Minute + time.Second)
	g.emit(prog(`%PROGRAMFILES%\Example\a.exe`))
	got := g.flushAll(&fakePoster{})
	if len(got) != 2 {
		t.Fatalf("rows %+v", got)
	}
}
