//go:build linux

package channels

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7-LINUX L5 item 4: each DLP channel's honest status for the heartbeat. "on" is silence; a
// channel that is not on names its reason; a channel that never ran is not on.

var visible = domain.DLPPolicy{Visibility: true}

func TestCodesSayNothingWithoutVisibility(t *testing.T) {
	ResetStatus()
	if got := Codes(domain.DLPPolicy{}, time.Now()); len(got) != 0 {
		t.Fatalf("visibility off, codes %v", got)
	}
}

func TestCodesBeforeAnyChannelRanAreNotOn(t *testing.T) {
	ResetStatus()
	got := Codes(visible, time.Now())
	want := []string{"dlp_clipboard:unsupported_no_session", "dlp_print:error_not_started", "dlp_removable:error_not_started"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("codes %v, want %v", got, want)
	}
}

func TestCodesOnIsSilentOtherwiseTheReasonIsNamed(t *testing.T) {
	ResetStatus()
	SetStatus(ChannelRemovable, StatusOn)
	SetStatus(ChannelPrint, "unsupported_no_cups")
	now := time.Now()
	if err := ReportSessionStatus(1000, ChannelClipboard, StatusOn, now); err != nil {
		t.Fatal(err)
	}
	got := Codes(visible, now)
	if !reflect.DeepEqual(got, []string{"dlp_print:unsupported_no_cups"}) {
		t.Fatalf("codes %v", got)
	}
	for _, c := range got {
		if strings.HasSuffix(c, ":on") || strings.HasSuffix(c, ":unsupported_os") {
			t.Fatalf("code %q", c)
		}
	}
}

func TestCodesSkipChannelsTheAdminTurnedOff(t *testing.T) {
	ResetStatus()
	p := domain.DLPPolicy{Visibility: true, Channels: map[string]string{
		domain.DestUSB: "off", domain.DestBurn: "off", domain.DestPrint: "off", domain.DestClipboard: "off"}}
	if got := Codes(p, time.Now()); len(got) != 0 {
		t.Fatalf("every channel off, codes %v", got)
	}
	p.Channels[domain.DestBurn] = "audit" // optical drives still asked: the removable channel reports
	if got := Codes(p, time.Now()); !reflect.DeepEqual(got, []string{"dlp_removable:error_not_started"}) {
		t.Fatalf("codes %v", got)
	}
}

func TestASessionReportCountsFiveMinutes(t *testing.T) {
	ResetStatus()
	SetStatus(ChannelRemovable, StatusOn)
	SetStatus(ChannelPrint, StatusOn)
	t0 := time.Now()
	if err := ReportSessionStatus(1000, ChannelClipboard, StatusOn, t0); err != nil {
		t.Fatal(err)
	}
	if got := Codes(visible, t0.Add(4*time.Minute)); len(got) != 0 {
		t.Fatalf("fresh report, codes %v", got)
	}
	if got := Codes(visible, t0.Add(6*time.Minute)); !reflect.DeepEqual(got, []string{"dlp_clipboard:unsupported_no_session"}) {
		t.Fatalf("stale report, codes %v", got)
	}
}

func TestASessionOnWinsElseTheNewestReasonIsShown(t *testing.T) {
	ResetStatus()
	SetStatus(ChannelRemovable, StatusOn)
	SetStatus(ChannelPrint, StatusOn)
	now := time.Now()
	_ = ReportSessionStatus(1000, ChannelClipboard, "error_x11_connect", now.Add(-2*time.Minute))
	_ = ReportSessionStatus(1001, ChannelClipboard, "unsupported_wayland", now.Add(-time.Minute))
	if got := Codes(visible, now); !reflect.DeepEqual(got, []string{"dlp_clipboard:unsupported_wayland"}) {
		t.Fatalf("codes %v", got)
	}
	_ = ReportSessionStatus(1002, ChannelClipboard, StatusOn, now.Add(-3*time.Minute))
	if got := Codes(visible, now); len(got) != 0 {
		t.Fatalf("one session watches the clipboard, codes %v", got)
	}
}

func TestASessionReportIsCheckedBeforeItCounts(t *testing.T) {
	ResetStatus()
	now := time.Now()
	for _, bad := range []struct{ ch, st string }{
		{ChannelPrint, StatusOn},     // print is the service's channel, not the session's
		{ChannelRemovable, StatusOn}, // so is removable
		{ChannelClipboard, "ok"},
		{ChannelClipboard, "ON"},
		{ChannelClipboard, "on;rm -rf"},
		{ChannelClipboard, "unsupported_"},
		{ChannelClipboard, "unsupported_" + strings.Repeat("x", 49)},
		{ChannelClipboard, "error_Bad"},
	} {
		if err := ReportSessionStatus(1000, bad.ch, bad.st, now); err == nil {
			t.Errorf("%s %q accepted", bad.ch, bad.st)
		}
	}
	if got := clipboardStatus(now); got != "unsupported_no_session" {
		t.Fatalf("a refused report counted: %q", got)
	}
	SetStatus(ChannelPrint, "fine")
	if got := Status(ChannelPrint); got != "error_bad_status" {
		t.Fatalf("an invalid service status is kept as %q", got)
	}
}
