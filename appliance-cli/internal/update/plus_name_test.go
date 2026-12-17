package update_test

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/safefs"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

// proof33 Lite run 5: incoming/<bundle folder> of a +N release (amastan-update-lite-r1.1.0+1.d) must
// be a name the CLI copy, the Apply cleanup and the agent sweep all accept.
func TestIncomingNameAcceptsTheReleaseBuildSuffix(t *testing.T) {
	for _, n := range []string{"amastan-update-lite-r1.1.0+1.d", "amastan-update-community-r1.2.0+12.d"} {
		if !update.IncomingNameRe.MatchString(n) || !safefs.ValidName(n) {
			t.Fatalf("%q refused", n)
		}
	}
	for _, n := range []string{"+1", ".", "..", "a/b+1", "a b+1"} {
		if update.IncomingNameRe.MatchString(n) {
			t.Fatalf("%q accepted", n)
		}
	}
}
