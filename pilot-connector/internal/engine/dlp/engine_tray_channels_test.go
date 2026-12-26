package dlp

import (
	"context"
	"sort"
	"strings"
	"testing"

	legacydlp "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/channels"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

// W7 integration item 10 (CTO, AS-7 review P3, A30): the service refuses the tray's forwarded
// clipboard and print events at once, on the tick DLP changes. StartSensors sets the policy,
// StopSensors sets Visibility=false, and onChannelEvent checks ChannelEnabled. These tests pin it.
// The hub runs on fake watchers (none of the PC's own), so no OS watcher starts here even when a
// guard is mutated away. Synthetic paths only.

const trayTok = "tok-tray"

type idleRunner struct{}

func (idleRunner) Run(ctx context.Context) { <-ctx.Done() }

func trayEngine(t *testing.T) *Engine {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	store := identity.NewStore()
	if err := store.Save(context.Background(), ports.Identity{DeviceID: "dev-1", DeviceToken: trayTok, Server: "https://192.0.2.9:8443"}); err != nil {
		t.Fatal(err)
	}
	w := channels.TestWatchers{
		Removable: func(func(legacydlp.Event), func(channels.FileWrite)) channels.Runner { return idleRunner{} },
		Sync:      func([]string, channels.SessionLister, func(channels.FileWrite)) channels.Runner { return idleRunner{} },
		Share:     func(func(legacydlp.Event)) channels.Runner { return idleRunner{} },
	}
	e := NewEngineForTest(store, nil, func(on channels.EventHandler) *channels.Hub { return channels.NewHubForTest(on, w, nil) })
	t.Cleanup(func() { _ = e.StopSensors(context.Background()) })
	return e
}

func trayPolicy(off ...string) domain.DLPPolicy {
	p := domain.DLPPolicy{Visibility: true, Channels: map[string]string{}}
	for _, c := range off {
		p.Channels[c] = "off"
	}
	return p
}

// fromTray forwards one clipboard and one print event, as the pipe handler does.
func fromTray(e *Engine, tag string) {
	e.IngestSessionEvent(legacydlp.Event{Path: "clipboard", FileName: "clip-" + tag, DestClass: domain.DestClipboard, Action: "copy"})
	e.IngestSessionEvent(legacydlp.Event{Path: `C:\u\doc.pdf`, FileName: "print-" + tag, DestClass: domain.DestPrint, Action: "print"})
}

func spooled(t *testing.T) string {
	t.Helper()
	evs, err := legacydlp.LoadSpoolV2(trayTok)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, ev := range evs {
		names = append(names, ev.FileName)
	}
	sort.Strings(names)
	return strings.Join(names, ",")
}

// (a) A channel set to "off" writes nothing to the spool; a channel still on does.
func TestTrayEventsOfAnOffChannelAreNotSpooled(t *testing.T) {
	ctx := context.Background()
	e := trayEngine(t)
	if err := e.StartSensors(ctx, trayPolicy(domain.DestClipboard)); err != nil {
		t.Fatal(err)
	}
	fromTray(e, "1")
	if got := spooled(t); got != "print-1" {
		t.Fatalf("clipboard off, print on: spooled %q, want print-1 only", got)
	}
	if err := e.StartSensors(ctx, trayPolicy(domain.DestPrint)); err != nil {
		t.Fatal(err)
	}
	fromTray(e, "2")
	if got := spooled(t); got != "clip-2,print-1" {
		t.Fatalf("print off, clipboard on: spooled %q, want clip-2 added only", got)
	}
	if err := e.StartSensors(ctx, trayPolicy(domain.DestClipboard, domain.DestPrint)); err != nil {
		t.Fatal(err)
	}
	fromTray(e, "3")
	if got := spooled(t); got != "clip-2,print-1" {
		t.Fatalf("both off: spooled %q, want nothing added", got)
	}
}

// (b) After StopSensors (visibility off), no event of any class is spooled.
// (c) When visibility comes back on, events are recorded again.
func TestTrayEventsAfterDLPStopsAreNotSpooledUntilItIsOnAgain(t *testing.T) {
	ctx := context.Background()
	e := trayEngine(t)
	if err := e.StartSensors(ctx, trayPolicy()); err != nil {
		t.Fatal(err)
	}
	fromTray(e, "1")
	if got := spooled(t); got != "clip-1,print-1" {
		t.Fatalf("DLP on: spooled %q, want both", got)
	}
	if err := e.StopSensors(ctx); err != nil {
		t.Fatal(err)
	}
	fromTray(e, "2")
	for _, class := range []string{domain.DestUSB, domain.DestSyncFolder, domain.DestNetworkShare, domain.DestBurn} {
		e.IngestSessionEvent(legacydlp.Event{Path: `E:\x`, FileName: "other-" + class, DestClass: class, Action: "write"})
	}
	if got := spooled(t); got != "clip-1,print-1" {
		t.Fatalf("after StopSensors: spooled %q, want nothing added", got)
	}
	if err := e.StartSensors(ctx, trayPolicy()); err != nil {
		t.Fatal(err)
	}
	fromTray(e, "3")
	if got := spooled(t); got != "clip-1,clip-3,print-1,print-3" {
		t.Fatalf("DLP on again: spooled %q, want clip-3 and print-3 added", got)
	}
}
