//go:build lab

package app

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

// Lab builds only (F-128): PILOT_INSECURE_SKIP_VERIFY is honoured, and an unpinned agent then
// applies nothing, whether the server is the right one or not.
func TestUnpinnedAgentRefusesWithSkipVerify(t *testing.T) {
	for name, fromOtherCA := range map[string]bool{"server from its CA": false, "server from another CA": true} {
		t.Run(name, func(t *testing.T) {
			b := pintest.New(t, "")
			issuer := b.CA
			if fromOtherCA {
				issuer = pintest.NewCA(t, "Another CA")
			}
			leaf := issuer.ServerCert(t)
			appliance := newFakeAppliance(t, &leaf)
			appliance.serve(sectionsFor(rogueGateway))
			enrolState(t, appliance.srv.URL, nil, b.CAPEM)
			t.Setenv("PILOT_INSECURE_SKIP_VERIFY", "1")
			g, err := startAgent(t)
			if err != nil {
				t.Fatal(err)
			}
			g.tick(t)
			if got := g.applied(); len(got) != 0 {
				t.Fatalf("applied %v with certificate checking off", got)
			}
			if ack := appliance.lastAck(t); !hasAll(ack.Refused, "network:no_pin") {
				t.Fatalf("refused=%v", ack.Refused)
			}
		})
	}
}

// No: a server outside the CA file; no CA file recorded (the system roots); a CA file with no
