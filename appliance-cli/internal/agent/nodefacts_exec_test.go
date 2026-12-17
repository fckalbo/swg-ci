package agent

import (
	"path/filepath"
	"reflect"
	"testing"
)

// The agent runs as root: its helpers are fixed absolute paths, never a PATH lookup.
func TestNodeFactsHelpersUseAbsolutePaths(t *testing.T) {
	for got, want := range map[string]string{binDocker: "/usr/bin/docker", binTimedatectl: "/usr/bin/timedatectl"} {
		if got != want || !filepath.IsAbs(got) {
			t.Fatalf("helper path %q, want absolute %q", got, want)
		}
	}
	want := []string{"show", "-p", "NTPSynchronized", "-p", "NTP", "--value"}
	if !reflect.DeepEqual(timedatectlArgs, want) {
		t.Fatalf("timedatectl args %v, want %v", timedatectlArgs, want)
	}
}

// A manifest ref must never be parsed as a docker flag: "--" ends the options.
func TestDockerImageInspectEndsOptionsBeforeRef(t *testing.T) {
	for _, ref := range []string{"amastan/sidecar:1.0", "-h", "--format={{.Config}}"} {
		got := dockerImageInspectArgs(ref)
		want := []string{"image", "inspect", "--format", "{{.Id}}", "--", ref}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("args for %q = %v, want %v", ref, got, want)
		}
	}
}
