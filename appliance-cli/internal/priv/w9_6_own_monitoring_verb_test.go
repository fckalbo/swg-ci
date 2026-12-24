package priv

import "testing"

// W9-6 ruling Q1: amastan-priv own-monitoring takes exactly on or off (never a service name).
func TestOwnMonitoringVerbGrammar(t *testing.T) {
	for _, a := range []string{"on", "off"} {
		if err := Parse(VerbOwnMonitoring, []string{a}); err != nil {
			t.Fatalf("own-monitoring %s: %v", a, err)
		}
	}
	for _, args := range [][]string{nil, {""}, {"ON"}, {"start"}, {"on", "off"}, {"on", "loki"}, {"on;id"}, {"--profile"}} {
		if err := Parse(VerbOwnMonitoring, args); err == nil {
			t.Fatalf("own-monitoring %q accepted", args)
		}
	}
}

func TestOwnMonitoringIsInTheVerbList(t *testing.T) {
	for _, v := range AllVerbNames() {
		if v == VerbOwnMonitoring {
			return
		}
	}
	t.Fatal("own-monitoring missing from AllVerbNames")
}
