//go:build !lab

package app

import (
	"context"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

// F-128: shipped builds ignore PILOT_INSECURE_SKIP_VERIFY. With the env set, behaviour matches
// the CA-file path (apply when the server chains to the recorded CA) or a TLS failure (other CA),
// never a special "certificate checking off" path that would widen what an unpinned agent takes.
func TestUnpinnedAgentSkipVerifyIgnoredShipped(t *testing.T) {
	t.Run("server from its CA still uses the CA file", func(t *testing.T) {
		b := pintest.New(t, "")
		leaf := b.CA.ServerCert(t)
		appliance := newFakeAppliance(t, &leaf)
		appliance.serve(sectionsFor(realGateway))
		g := enrolledAgent(t, appliance.srv.URL, nil, b.CAPEM)
		t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
		g.tick(t)
		if got := g.applied(); !hasAll(got, "proxy", "dns", "firewall", "browser", "dlp") {
			t.Fatalf("shipped skip-verify ignored: want CA-file apply, got %v", got)
		}
	})
	t.Run("server from another CA still fails TLS", func(t *testing.T) {
		b := pintest.New(t, "")
		issuer := pintest.NewCA(t, "Another CA")
		leaf := issuer.ServerCert(t)
		appliance := newFakeAppliance(t, &leaf)
		appliance.serve(sectionsFor(rogueGateway))
		enrolState(t, appliance.srv.URL, nil, b.CAPEM)
		t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
		g, err := startAgent(t)
		if err != nil {
			t.Fatal(err)
		}
		_ = g.app.Reconciler.Once(context.Background())
		if got := g.applied(); len(got) != 0 {
			t.Fatalf("applied %v despite foreign CA (skip-verify must stay ignored)", got)
		}
		if fetches, _ := appliance.counts(); fetches != 0 {
			t.Fatalf("fetched desired state with skip-verify against a foreign CA (%d)", fetches)
		}
	})
}

// No: a server outside the CA file; no CA file recorded (the system roots); a CA file with no
