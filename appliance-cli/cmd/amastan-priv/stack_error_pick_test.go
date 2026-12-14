package main

import "testing"

func TestPickStackErrorPrefersTheScriptsOwnMessage(t *testing.T) {
	// Journal of a failed start as rc9 produced it (compose progress lines in between).
	out := "amastan-stack-up: waiting up to 600s for the sidecar-a policy snapshot\n" +
		" Container amastan-community-sidecar-a-1 Started\n" +
		"amastan-stack-up: sidecar-a is restarting while waiting for its policy snapshot — check: docker logs 0dbf14116399\n" +
		" Container x Stopped\n"
	want := "sidecar-a is restarting while waiting for its policy snapshot — check: docker logs 0dbf14116399"
	if got := pickStackError(out); got != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
	if got := pickStackError(" only compose output\n"); got != "only compose output" {
		t.Fatalf("fallback: got %q", got)
	}
	if got := pickStackError("\n"); got != "" {
		t.Fatalf("empty: got %q", got)
	}
}
