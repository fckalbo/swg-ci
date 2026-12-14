package main

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

func TestResetFailedBeforeDeliberateStackRestartArgs(t *testing.T) {
	args := priv.ResetFailedBeforeDeliberateStackRestartArgs()
	if len(args) != 3 || args[0] != "reset-failed" {
		t.Fatalf("args=%v", args)
	}
	if args[1] != "amastan-stack.service" || args[2] != "docker.service" {
		t.Fatalf("units=%v", args[1:])
	}
}
