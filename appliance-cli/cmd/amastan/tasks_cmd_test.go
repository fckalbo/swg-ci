package main

import (
	"bytes"
	"strings"
	"testing"
)

func TestTasksAppearsInUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := execute(nil, &stdout, &stderr)
	out := stdout.String() + stderr.String()
	if code != 0 && code != 2 {
		t.Fatalf("no-args exit=%d out=%q", code, out)
	}
	if !strings.Contains(out, "amastan tasks") {
		t.Fatalf("usage must document tasks subcommand; got:\n%s", out)
	}
}

func TestTasksHelpListsShowFollowJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := execute([]string{"tasks", "--help"}, &stdout, &stderr)
	combined := stdout.String() + stderr.String()
	if code != 0 && !strings.Contains(combined, "show") {
		t.Fatalf("tasks help exit=%d out=%q", code, combined)
	}
	for _, want := range []string{"show", "follow", "--json"} {
		if !strings.Contains(combined, want) {
			t.Fatalf("tasks help must mention %q; got:\n%s", want, combined)
		}
	}
}
