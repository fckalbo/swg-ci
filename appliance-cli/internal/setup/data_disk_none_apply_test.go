package setup

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
)

func TestFullApplyDataDiskNoneNoDataVerb(t *testing.T) {
	d, _, _ := fullapplyFixture(t)
	d.Pack = PackCommunityLite
	d.Storage.DataDisk = "none"
	runner := &plan.FakeRunner{}
	_, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range runner.Calls {
		if strings.Contains(c.Verb, "data-disk") {
			t.Fatalf("unexpected data-disk verb: %+v", c)
		}
	}
}
