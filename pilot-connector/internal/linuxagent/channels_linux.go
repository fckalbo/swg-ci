//go:build linux

package linuxagent

import (
	"context"
	"runtime"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

// W7-LINUX L1 item 6 (parity row 7): honest per-channel status. The channels this Linux build
// does not carry out yet say so in the ack and heartbeat "refused" list (telemetry.refused on the
// appliance), and only when desired state asks for them.
//
// When an area lands its code goes from this list. The proxy, DNS, firewall, browser and CA codes
// come from their enforcers (P1a). The isolated-browser launch went through the session helper in
// L4: its code went, and the session area's own session:unsupported_<reason> codes come from the
// helpers (session_linux.go). The DLP channels (L5) give their own status while DLP visibility
// asks for them: dlp_removable / dlp_print / dlp_clipboard, each with unsupported_<reason> or
// error_<reason> when it is not on (dlp_linux.go, channels.Codes). The software catalogue landed
// (L6): each item reports its own software:<id>:<reason> through the reconciler, and the agent's
// self-update reports its codes through channelExtraCodes.

// channelExtraCodes adds codes that come from outside the reconciler (the self-update, L6).
var channelExtraCodes func() []string

// extraCodes also carries a refused boot restore of the anti-bypass table (L2 N1,
// firewall_restore_linux.go) until a heartbeat carrying it is accepted.
func extraCodes() []string {
	var out []string
	if channelExtraCodes != nil {
		out = channelExtraCodes()
	}
	return append(out, restoreCodes()...)
}

func unsupportedChannels(d domain.DesiredState) []string {
	return append(sessions.codes(d), dlpCodes(d)...)
}

func withCodes(s domain.TelemetrySummary, codes []string) domain.TelemetrySummary {
	if len(codes) == 0 {
		return s
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(s.Refused)+len(codes))
	for _, c := range append(append([]string{}, s.Refused...), codes...) {
		if !seen[c] {
			seen[c] = true
			out = append(out, c)
		}
	}
	s.Refused = out
	return s
}

type channelGetter struct {
	inner   ports.PolicyGetter
	desired func() domain.DesiredState
}

// withChannelStatus wraps the reconciler's live-client getter. The live client follows every
// control-plane move (each Get asks the inner getter again).
func withChannelStatus(inner ports.PolicyGetter, desired func() domain.DesiredState) ports.PolicyGetter {
	return channelGetter{inner: inner, desired: desired}
}

func (g channelGetter) Get() ports.PolicyClient {
	if g.inner == nil {
		return nil
	}
	pc := g.inner.Get()
	if pc == nil {
		return nil
	}
	if c, ok := pc.(*controlplane.Client); ok {
		if c == nil {
			return nil
		}
		// Embedding keeps PinnedChannel, CAFileChannel, VerifiedNextCA and RefreshDeviceToken,
		// which the reconciler asks the live client for.
		return &channelClient{Client: c, desired: g.desired}
	}
	return &channelPolicy{PolicyClient: pc, desired: g.desired}
}

type channelClient struct {
	*controlplane.Client
	desired func() domain.DesiredState
}

func (c *channelClient) AckDesiredState(ctx context.Context, tok string, s domain.TelemetrySummary) error {
	// The ack also says this PC's architecture: the appliance offers the agent update for it only.
	return c.Client.AckDesiredStateWithArch(ctx, tok, withCodes(s, append(unsupportedChannels(c.desired()), extraCodes()...)), runtime.GOARCH)
}

func (c *channelClient) Heartbeat(ctx context.Context, tok string, s domain.TelemetrySummary) error {
	codes := append(unsupportedChannels(c.desired()), extraCodes()...)
	err := c.Client.Heartbeat(ctx, tok, withCodes(s, codes))
	accepted(err, codes)
	return err
}

type channelPolicy struct {
	ports.PolicyClient
	desired func() domain.DesiredState
}

func (c *channelPolicy) AckDesiredState(ctx context.Context, tok string, s domain.TelemetrySummary) error {
	return c.PolicyClient.AckDesiredState(ctx, tok, withCodes(s, append(unsupportedChannels(c.desired()), extraCodes()...)))
}

func (c *channelPolicy) Heartbeat(ctx context.Context, tok string, s domain.TelemetrySummary) error {
	codes := append(unsupportedChannels(c.desired()), extraCodes()...)
	err := c.PolicyClient.Heartbeat(ctx, tok, withCodes(s, codes))
	accepted(err, codes)
	return err
}

// accepted clears a refused boot restore once the appliance accepted a heartbeat carrying it.
func accepted(err error, codes []string) {
	if err != nil {
		return
	}
	for _, c := range codes {
		if strings.HasPrefix(c, "firewall:restore_") {
			restoreReported()
			return
		}
	}
}
