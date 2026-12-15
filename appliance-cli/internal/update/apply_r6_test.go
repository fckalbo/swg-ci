package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// P3: opening a FIFO must not hang (O_NONBLOCK) and must refuse non-regular.
func TestOpenUntrustedFileRefusesFIFOWithoutHang(t *testing.T) {
	dir := t.TempDir()
	fifo := filepath.Join(dir, "member.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}

	done := make(chan error, 1)
	go func() {
		_, err := openUntrustedFile(fifo)
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected refuse for FIFO")
		}
		if !strings.Contains(strings.ToLower(err.Error()), "non-regular") &&
			!strings.Contains(strings.ToLower(err.Error()), "fifo") {
			// Accept any refuse; message should mention non-regular after the fix.
			t.Logf("refuse error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("openUntrustedFile blocked on FIFO (need O_NONBLOCK before Fstat)")
	}
}

// P3: bundle walk must refuse (not skip) special files such as FIFOs.
func TestRefuseUnlistedBundleSpecialFile(t *testing.T) {
	dir := t.TempDir()
	member := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(member, []byte("ok\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sum, err := FileSHA256Hex(dir, "ok.txt")
	if err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "planted.fifo")
	if err := unix.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	m := &Manifest{Members: map[string]string{"ok.txt": sum}}

	done := make(chan error, 1)
	go func() {
		done <- RefuseUnlistedBundleFiles(dir, m)
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected refuse for FIFO planted in bundle")
		}
		low := strings.ToLower(err.Error())
		if !strings.Contains(low, "special") && !strings.Contains(low, "fifo") && !strings.Contains(low, "non-regular") {
			t.Fatalf("expected special-file refuse, got %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("RefuseUnlistedBundleFiles blocked on FIFO")
	}
}

// P4: a symlinked intermediate directory under the bundle/stage root must be refused.
func TestHashAndCopyMemberRefusesSymlinkedIntermediateDir(t *testing.T) {
	root := t.TempDir()
	real := filepath.Join(root, "realdir")
	if err := os.MkdirAll(real, 0o700); err != nil {
		t.Fatal(err)
	}
	payload := []byte("payload-bytes\n")
	if err := os.WriteFile(filepath.Join(real, "member.bin"), payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, filepath.Join(root, "sub")); err != nil {
		t.Fatal(err)
	}
	want, err := FileSHA256Hex(real, "member.bin")
	if err != nil {
		t.Fatal(err)
	}
	to := filepath.Join(t.TempDir(), "out", "member.bin")
	err = hashAndCopyMember(root, "sub/member.bin", to, want)
	if err == nil {
		t.Fatal("expected refuse when an intermediate path component is a symlink")
	}
	if _, err := os.Lstat(to); err == nil {
		t.Fatal("destination must not be created when intermediate dir is a symlink")
	}
}

// P4: installConfigAndWasm must leave previous live config untouched when a
// later member refuses (atomic stage-then-rename).
func TestInstallConfigAndWasmAtomicRefuseLeavesPrevious(t *testing.T) {
	live := enableTestLiveRoot(t)
	prevPath := filepath.Join(live, "opt/amastan", "app.yaml")
	if err := os.MkdirAll(filepath.Dir(prevPath), 0o750); err != nil {
		t.Fatal(err)
	}
	const oldBody = "OLD_CONFIG=1\n"
	if err := os.WriteFile(prevPath, []byte(oldBody), 0o644); err != nil {
		t.Fatal(err)
	}

	stage := t.TempDir()
	cfg := filepath.Join(stage, "config", "app.yaml")
	if err := os.MkdirAll(filepath.Dir(cfg), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte("NEW_CONFIG=1\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	m := &Manifest{
		ConfigPaths: []string{"app.yaml"},
		Wasm:        &WasmEntry{Path: "wasm/missing.wasm", SHA256: "deadbeef"},
	}
	err := installConfigAndWasm(stage, m)
	if err == nil {
		t.Fatal("expected refuse when staged wasm is missing")
	}
	got, readErr := os.ReadFile(prevPath)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if string(got) != oldBody {
		t.Fatalf("live config mutated on mid-install refuse: got %q want %q", got, oldBody)
	}
}
