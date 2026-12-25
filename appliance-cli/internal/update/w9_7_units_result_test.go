package update_test

// W9 item 7 round 2, Q-UNITS (A): the update's result lists the host units its refresh installed
// with new bytes and when each applies (no unit is restarted by the refresh).

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func TestW97TheUpdateResultListsTheChangedUnits(t *testing.T) {
	for name, reported := range map[string][]update.UnitChange{
		"changed": {
			{Unit: "amastan-agent.service", Path: "/etc/systemd/system/amastan-agent.service", Applies: "next_start_or_reboot"},
			{Unit: "amastan-stack.service", Path: "/etc/systemd/system/amastan-stack.service", Applies: "now"},
		},
		"none": nil,
	} {
		t.Run(name, func(t *testing.T) {
			root := testRoot(t)
			deps := onN(t, root)
			seedLiveFiles(t, root)
			deps.UnitsChanged = func() []update.UnitChange { return reported }
			task, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps})
			if err != nil || task.State != "done" {
				t.Fatalf("apply: %v %+v", err, task)
			}
			raw, err := json.Marshal(task.Result)
			if err != nil {
				t.Fatal(err)
			}
			var res struct {
				Units []update.UnitChange `json:"units_changed"`
			}
			if err := json.Unmarshal(raw, &res); err != nil {
				t.Fatal(err)
			}
			want := reported
			if want == nil {
				want = []update.UnitChange{}
			}
			if res.Units == nil || !reflect.DeepEqual(res.Units, want) {
				t.Fatalf("result units_changed %+v, want %+v (raw %s)", res.Units, want, raw)
			}
		})
	}
}
