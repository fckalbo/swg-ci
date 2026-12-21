//go:build linux

package linuxpolicy

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// Round 3 (core review P3): the network area runs nft, dconf, apt-config, systemctl and snap by
// absolute path, as the trust area runs update-ca-certificates; PATH never picks the program.
// Programs of those names planted first on PATH must never run, and a name the agent does not
// know is never looked up on PATH.
func TestSystemToolsRunByAbsolutePathNeverFromPATH(t *testing.T) {
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "planted-ran")
	planted := "#!/bin/sh\necho \"$0 $*\" >> " + marker + "\nexit 0\n"
	names := []string{"nft", "dconf", "apt-config", "systemctl", "snap", "amastan-unknown-tool"}
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(bin, n), []byte(planted), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	r := execRunner{}
	for _, n := range names {
		// --version: harmless for the real tools when they are installed on this host.
		_, _ = r.Run(context.Background(), nil, n, "--version")
	}
	if raw, err := os.ReadFile(marker); err == nil {
		t.Fatalf("a program planted on PATH ran instead of the system tool:\n%s", raw)
	}
	if r.Has("amastan-unknown-tool") {
		t.Fatal("Has looked an unknown tool up on PATH")
	}
	if _, err := r.Run(context.Background(), nil, "amastan-unknown-tool"); err == nil {
		t.Fatal("Run ran a tool the agent does not know")
	}
}
