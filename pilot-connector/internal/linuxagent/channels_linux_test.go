//go:build linux

package linuxagent

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

// W7-LINUX L1 item 6 (parity row 7): the ack carries an honest per-channel status. P1a made the
// proxy, DNS, firewall, browser and CA enforcers refuse with "<area>:unsupported_os". The channels
// this Linux build does not do at all yet (the RBI open in the user's browser, the software
// catalogue, the removable / clipboard / print DLP channels) said nothing: a PC asked for them
// looked fine. The Linux service adds their code to the ack's refused list when desired state asks
// for them, and only then. The console shows *:unsupported_os as "Not supported on this system yet".

type recPolicy struct {
	acks   []domain.TelemetrySummary
	hbs    []domain.TelemetrySummary
	ackErr error
}

func (p *recPolicy) FetchDesiredState(context.Context, string) (domain.DesiredState, error) {
	return domain.DesiredState{}, nil
}
func (p *recPolicy) AckDesiredState(_ context.Context, _ string, s domain.TelemetrySummary) error {
	p.acks = append(p.acks, s)
	return p.ackErr
}
func (p *recPolicy) Heartbeat(_ context.Context, _ string, s domain.TelemetrySummary) error {
	p.hbs = append(p.hbs, s)
	return nil
}
func (p *recPolicy) PostDLPEvents(context.Context, string, []domain.DLPEvent) (int, error) {
	return 0, nil
}
func (p *recPolicy) PostDLPEventsFull(context.Context, string, []domain.DLPEvent) (domain.DLPEventsResponse, error) {
	return domain.DLPEventsResponse{}, nil
}
func (p *recPolicy) PostDLPJustify(context.Context, string, string, string) error { return nil }
func (p *recPolicy) PostDLPDecisionOutcomes(context.Context, string, []domain.DLPDecisionOutcome) error {
	return nil
}

type getter struct{ c ports.PolicyClient }

func (g getter) Get() ports.PolicyClient { return g.c }

func TestAckNamesTheChannelsLinuxCannotDoYetWhenAsked(t *testing.T) {
	rec := &recPolicy{}
	desired := domain.DesiredState{
		RBILaunch: &domain.RBILaunch{ID: "l1", URL: "https://kasm.example/"},
		Software:  domain.SoftwarePolicy{Browsers: []domain.SoftwareBrowser{{ID: "chrome"}}},
		DLP:       domain.DLPPolicy{Visibility: true},
	}
	g := withChannelStatus(getter{rec}, func() domain.DesiredState { return desired })
	err := g.Get().AckDesiredState(context.Background(), "tok", domain.TelemetrySummary{Refused: []string{"network:unsupported_os", "dlp_print:unsupported_os"}})
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(rec.acks[0].Refused, ",")
	// L4: an RBI launch goes through the session helper now; rbi_launch:unsupported_os is gone.
	if strings.Contains(got, "rbi_launch:unsupported_os") {
		t.Errorf("ack refused %v still says RBI open is unsupported", rec.acks[0].Refused)
	}
	// L5: the DLP channels give their own status (dlp_linux_test.go); a code the summary already
	// carries is still reported once.
	for _, want := range []string{"network:unsupported_os", "dlp_print:unsupported_os"} {
		if !strings.Contains(got, want) {
			t.Errorf("ack refused %q lacks %s", got, want)
		}
	}
	// W7-LINUX L6: the software catalogue is done on Linux (.deb); each item reports its own
	// result (software:<id>:<reason>), never a blanket "not supported".
	if strings.Contains(got, "software:unsupported_os") {
		t.Errorf("ack refused %q still says the software catalogue is unsupported", got)
	}
	if strings.Count(got, "dlp_print:unsupported_os") != 1 {
		t.Errorf("a code is reported once: %q", got)
	}
}

func TestAckAddsNothingWhenNothingUnsupportedIsAsked(t *testing.T) {
	rec := &recPolicy{}
	g := withChannelStatus(getter{rec}, func() domain.DesiredState { return domain.DesiredState{Version: 3} })
	if err := g.Get().AckDesiredState(context.Background(), "tok", domain.TelemetrySummary{}); err != nil {
		t.Fatal(err)
	}
	if len(rec.acks[0].Refused) != 0 {
		t.Fatalf("nothing asked, nothing refused: %v", rec.acks[0].Refused)
	}
}

// The first-tick revert depends on the ack and heartbeat errors: they pass through unchanged.
func TestAckErrorsPassThroughForTheFirstTickRevert(t *testing.T) {
	boom := errors.New("HTTP 500")
	rec := &recPolicy{ackErr: boom}
	g := withChannelStatus(getter{rec}, func() domain.DesiredState { return domain.DesiredState{} })
	if err := g.Get().AckDesiredState(context.Background(), "tok", domain.TelemetrySummary{}); !errors.Is(err, boom) {
		t.Fatalf("ack error %v, want the client's", err)
	}
	if err := g.Get().Heartbeat(context.Background(), "tok", domain.TelemetrySummary{OSUser: "alice"}); err != nil || rec.hbs[0].OSUser != "alice" {
		t.Fatalf("heartbeat %v %+v", err, rec.hbs)
	}
}

// The reconciler asks the live client how its answers arrived (pinned channel, CA file), whether a
// next-CA leaf was verified, and refreshes the token through it. Wrapping must keep all of that.
func TestTheWrappedControlPlaneClientKeepsItsChannelChecks(t *testing.T) {
	c, err := controlplane.New("https://192.0.2.79:8443", "")
	if err != nil {
		t.Fatal(err)
	}
	g := withChannelStatus(getter{c}, func() domain.DesiredState { return domain.DesiredState{} })
	pol := g.Get()
	if _, ok := pol.(interface{ PinnedChannel() bool }); !ok {
		t.Error("PinnedChannel lost")
	}
	if _, ok := pol.(interface{ CAFileChannel() bool }); !ok {
		t.Error("CAFileChannel lost")
	}
	if _, ok := pol.(interface{ VerifiedNextCA() string }); !ok {
		t.Error("VerifiedNextCA lost")
	}
	if _, ok := pol.(interface {
		RefreshDeviceToken(context.Context, string) (string, error)
	}); !ok {
		t.Error("RefreshDeviceToken lost")
	}
}

func TestNoLiveClientStaysNoClient(t *testing.T) {
	g := withChannelStatus(getter{nil}, func() domain.DesiredState { return domain.DesiredState{} })
	if g.Get() != nil {
		t.Fatal("not enrolled: Get must stay nil, the reconciler checks it")
	}
}
