package priv

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveNetplanBinIgnoresPATH(t *testing.T) {
	root := t.TempDir()
	evil := filepath.Join(root, "netplan")
	if err := os.WriteFile(evil, []byte("#!/bin/sh\nexit 9\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", root+":/usr/sbin:/usr/bin")
	if ResolveNetplanBin() != BinNetplan {
		t.Fatalf("got %q want %q", ResolveNetplanBin(), BinNetplan)
	}
}

func TestCommandEnvIsMinimal(t *testing.T) {
	cmd := Command(BinID, "-V")
	if len(cmd.Env) == 0 {
		t.Fatal("empty env")
	}
	joined := ""
	for _, e := range cmd.Env {
		joined += e + "\n"
	}
	if !containsLine(joined, "PATH=/usr/sbin:/usr/bin:/sbin:/bin") {
		t.Fatal(joined)
	}
}

func containsLine(hay, needle string) bool {
	return len(needle) > 0 && (hay == needle || len(hay) > len(needle) && indexSubstr(hay, needle))
}

func indexSubstr(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
