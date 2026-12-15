package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func enableTestLiveRoot(t *testing.T) string {
	t.Helper()
	marker := filepath.Join(t.TempDir(), "marker")
	if err := os.WriteFile(marker, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	live := t.TempDir()
	t.Setenv("AMASTAN_PRIV_LIVE_ROOT", live)
	return live
}

// P2: a staged config/Wasm member missing at install refuses (never skipped).
func TestInstallConfigAndWasmRefusesMissing(t *testing.T) {
	_ = enableTestLiveRoot(t)
	stage := t.TempDir()
	m := &Manifest{
		ConfigPaths: []string{"missing.yaml"},
		Wasm:        &WasmEntry{Path: "wasm/missing.wasm", SHA256: "deadbeef"},
	}
	err := installConfigAndWasm(stage, m)
	if err == nil {
		t.Fatal("expected refuse when staged config is missing")
	}
	if !strings.Contains(err.Error(), "staged config") {
		t.Fatalf("expected staged config refuse, got %v", err)
	}

	// Config present, Wasm missing — still refuse (never skip a missing staged member).
	stage2 := t.TempDir()
	cfg := filepath.Join(stage2, "config", "ok.yaml")
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("x: 1\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	m2 := &Manifest{
		ConfigPaths: []string{"ok.yaml"},
		Wasm:        &WasmEntry{Path: "wasm/missing.wasm", SHA256: "deadbeef"},
	}
	err = installConfigAndWasm(stage2, m2)
	if err == nil {
		t.Fatal("expected refuse when staged wasm is missing")
	}
	if !strings.Contains(err.Error(), "staged wasm") {
		t.Fatalf("expected staged wasm refuse, got %v", err)
	}
}

// P2: O_NOFOLLOW — FileSHA256Hex must refuse a symlink (never follow/hash the target).
func TestFileSHA256HexRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("secret-bytes\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "member.bin")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	_, err := FileSHA256Hex(dir, "member.bin")
	if err == nil {
		t.Fatal("FileSHA256Hex must refuse a symlink member")
	}
}

// P2: hashAndCopyMember refuses a symlink source before writing any destination byte.
func TestHashAndCopyMemberRefusesSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("payload\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	from := filepath.Join(dir, "member.bin")
	if err := os.Symlink(target, from); err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(dir, "out", "member.bin")
	err := hashAndCopyMember(dir, "member.bin", to, "00")
	if err == nil {
		t.Fatal("expected symlink refuse")
	}
	if _, err := os.Lstat(to); err == nil {
		t.Fatal("destination must not be created when source is a symlink")
	}
}
