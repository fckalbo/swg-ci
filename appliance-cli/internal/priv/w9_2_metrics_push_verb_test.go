package priv

import "testing"

// W9-2 §4.6: amastan-priv metrics-push takes exactly one of start, reload, stop.
func TestMetricsPushVerbGrammar(t *testing.T) {
	for _, a := range []string{"start", "reload", "stop"} {
		if err := Parse(VerbMetricsPush, []string{a}); err != nil {
			t.Fatalf("metrics-push %s: %v", a, err)
		}
	}
	for _, args := range [][]string{nil, {""}, {"up"}, {"start", "stop"}, {"start;id"}, {"--profile"}} {
		if err := Parse(VerbMetricsPush, args); err == nil {
			t.Fatalf("metrics-push %q accepted", args)
		}
	}
}
