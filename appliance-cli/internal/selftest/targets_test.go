package selftest

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveOperabilityFromComposeCmd(t *testing.T) {
	dir := t.TempDir()
	runtime := filepath.Join(dir, "config", "dynamic", "runtime.env")
	if err := os.MkdirAll(filepath.Dir(runtime), 0o750); err != nil {
		t.Fatal(err)
	}
	body := "SWG_COMPOSE_CMD=docker compose -p amastan-community -f docker-compose.yml --profile appliance\n"
	if err := os.WriteFile(runtime, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	project, sidecar := ResolveOperability(dir)
	if project != "amastan-community" || sidecar != "amastan-community-sidecar-a-1" {
		t.Fatalf("got %q %q", project, sidecar)
	}
}

func TestResolveOperabilityCommunitySKU(t *testing.T) {
	dir := t.TempDir()
	runtime := filepath.Join(dir, "config", "dynamic", "runtime.env")
	if err := os.MkdirAll(filepath.Dir(runtime), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(runtime, []byte("SWG_SKU=community\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	project, sidecar := ResolveOperability(dir)
	if project != communityComposeProject || sidecar != communityComposeProject+"-sidecar-a-1" {
		t.Fatalf("got %q %q", project, sidecar)
	}
}
