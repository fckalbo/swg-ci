//go:build linux

package linuxagent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/channels"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W7-LINUX L5 item 4 (parity row 13): the ack and heartbeat carry each DLP channel's real status
// (no fixed dlp_*:unsupported_os any more), and the session helper's clipboard status and events
// are tied to the kernel's uid of the sender.

func TestHeartbeatCarriesEachDLPChannelsRealStatus(t *testing.T) {
	channels.ResetStatus()
	t.Cleanup(channels.ResetStatus)
	channels.SetStatus(channels.ChannelRemovable, channels.StatusOn)
	channels.SetStatus(channels.ChannelPrint, "unsupported_remote_cups_server")
	if err := channels.ReportSessionStatus(1000, channels.ChannelClipboard, "unsupported_wayland", time.Now()); err != nil {
		t.Fatal(err)
	}
	rec := &recPolicy{}
	desired := domain.DesiredState{DLP: domain.DLPPolicy{Visibility: true}}
	g := withChannelStatus(getter{rec}, func() domain.DesiredState { return desired })
	if err := g.Get().Heartbeat(context.Background(), "tok", domain.TelemetrySummary{}); err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rec.hbs[0].Refused, ",")
	if got != "dlp_clipboard:unsupported_wayland,dlp_print:unsupported_remote_cups_server" {
		t.Fatalf("heartbeat refused %q", got)
	}

	// Nothing ran yet: not on, and said so.
	channels.ResetStatus()
	rec = &recPolicy{}
	g = withChannelStatus(getter{rec}, func() domain.DesiredState { return desired })
	_ = g.Get().AckDesiredState(context.Background(), "tok", domain.TelemetrySummary{})
	got = strings.Join(rec.acks[0].Refused, ",")
	for _, want := range []string{"dlp_removable:error_not_started", "dlp_print:error_not_started", "dlp_clipboard:unsupported_no_session"} {
		if !strings.Contains(got, want) {
			t.Errorf("ack refused %q lacks %s", got, want)
		}
	}
	if strings.Contains(got, ":unsupported_os") {
		t.Errorf("a DLP channel still claims a fixed unsupported_os: %q", got)
	}

	// Visibility off: no DLP code at all.
	rec = &recPolicy{}
	g = withChannelStatus(getter{rec}, func() domain.DesiredState { return domain.DesiredState{} })
	_ = g.Get().AckDesiredState(context.Background(), "tok", domain.TelemetrySummary{})
	if len(rec.acks[0].Refused) != 0 {
		t.Fatalf("visibility off, refused %v", rec.acks[0].Refused)
	}
}

func TestTheSessionsClipboardStatusIsTheSendersAndChecked(t *testing.T) {
	channels.ResetStatus()
	t.Cleanup(channels.ResetStatus)
	body, _ := json.Marshal(ipc.DLPChannelStatus{Channel: "dlp_clipboard", Status: "on"})
	reply, err := handleDLPChannelStatus(ipc.Peer{UID: 1000}, ipc.Message{Type: ipc.TypeDLPChannelStatus, ID: "7", Body: body})
	if err != nil || reply == nil || reply.Type != ipc.TypeStatus {
		t.Fatalf("reply %+v err %v", reply, err)
	}
	if codes := channels.Codes(domain.DLPPolicy{Visibility: true, Channels: map[string]string{"usb": "off", "burn": "off", "print": "off"}}, time.Now()); len(codes) != 0 {
		t.Fatalf("clipboard reported on, codes %v", codes)
	}
	for _, bad := range []string{`{"channel":"dlp_print","status":"on"}`, `{"channel":"dlp_clipboard","status":"ok"}`, `not json`} {
		if _, err := handleDLPChannelStatus(ipc.Peer{UID: 1000}, ipc.Message{Body: json.RawMessage(bad)}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}

func TestASessionDLPEventNamesTheKernelsSender(t *testing.T) {
	var got []dlp.Event
	setDLPIngest(func(ev dlp.Event) { got = append(got, ev) })
	t.Cleanup(func() { setDLPIngest(nil) })
	old := lookupUID
	lookupUID = func(uid uint32) string {
		if uid == 1000 {
			return "alice"
		}
		return "uid:" + "x"
	}
	t.Cleanup(func() { lookupUID = old })
	body, _ := json.Marshal(dlp.Event{Path: "clipboard://text", DestClass: "clipboard", Action: "copy", LocalUser: "root"})
	if _, err := handleSessionDLPEvent(ipc.Peer{UID: 1000}, ipc.Message{Type: ipc.TypeDLPEvent, Body: body}); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].LocalUser != "alice" || got[0].DestClass != "clipboard" {
		t.Fatalf("ingested %+v", got)
	}
	if _, err := handleSessionDLPEvent(ipc.Peer{UID: 1000}, ipc.Message{Body: json.RawMessage(`{`)}); err == nil {
		t.Fatal("a bad body was taken")
	}
}

func TestTheServiceTakesTheDLPSessionTypesOnItsSocket(t *testing.T) {
	registerDLPSocketTypes()
	srv := ipc.NewServer("", nil)
	for _, typ := range []string{"dlp.channel.status", "dlp.event"} {
		if srv.PeerHandlers[typ] == nil {
			t.Errorf("%s has no peer handler: the sender's uid would not be known", typ)
		}
	}
	// The real lookup names this test's own uid, and a uid nobody has as uid:<n>.
	if n := lookupUID(uint32(os.Getuid())); n == "" || strings.HasPrefix(n, "uid:") {
		t.Errorf("own uid named %q", n)
	}
	if n := lookupUID(4000000001); n != "uid:4000000001" {
		t.Errorf("unknown uid named %q", n)
	}
}
