package update_test

// W9 item 7 round 3, Q-ROLLBACK-NEW-SOURCE (A) (RULINGS (CTO) W9 ITEM 7 ROUND 3): the update's
// refresh records each host file's prior state in the rollback point (host-files/host.json, and
// the bytes of each file that existed at host-files/<index>); a rollback restores exactly that
// state (the bytes, mode and owner back; a file that was absent deleted), from the run's point
// (a failed restart) and from previous/ (a manual rollback after a healthy update). The record is
// written here by the fake restart as the refresh writes it, so these tests build before the code.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

type w97HostEntry struct {
	Path    string `json:"path"`
	Existed bool   `json:"existed"`
	Mode    string `json:"mode,omitempty"`
	UID     int    `json:"uid"`
	GID     int    `json:"gid"`
	Size    int64  `json:"size"`
	SHA256  string `json:"sha256,omitempty"`
}

// w97Host: one host file that existed (old bytes, 0600) and one the update adds.
type w97Host struct{ kept, added string }

func w97SeedHost(t *testing.T, root string) w97Host {
	t.Helper()
	h := w97Host{
		kept:  filepath.Join(root, "etc/systemd/system/amastan-stack.service"),
		added: filepath.Join(root, "etc/ssh/sshd_config.d/40-amastan-hardening.conf"),
	}
	writeFile(t, h.kept, "old stack unit\n")
	if err := os.Chmod(h.kept, 0o600); err != nil {
		t.Fatal(err)
	}
	return h
}

// w97RecordAndChange does what the refresh does before and while installing: record the prior
// state in the rollback point, then change the host files.
func w97RecordAndChange(t *testing.T, h w97Host, corrupt bool) error {
	dir := filepath.Join(update.RollbackPointDir(), "host-files")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	old, err := os.ReadFile(h.kept)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(old)
	if corrupt {
		sum[0] ^= 0xff
	}
	rec := map[string]any{"format": 1, "files": []w97HostEntry{
		{Path: "/etc/systemd/system/amastan-stack.service", Existed: true, Mode: "0600", UID: os.Getuid(), GID: os.Getgid(), Size: int64(len(old)), SHA256: hex.EncodeToString(sum[:])},
		{Path: "/etc/ssh/sshd_config.d/40-amastan-hardening.conf", Existed: false},
	}}
	raw, _ := json.Marshal(rec)
	if err := os.WriteFile(filepath.Join(dir, strconv.Itoa(0)), old, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "host.json"), raw, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(h.kept, []byte("new stack unit\n"), 0o644); err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(h.added), 0o755); err != nil {
		return err
	}
	return os.WriteFile(h.added, []byte("PasswordAuthentication no\n"), 0o644)
}

func w97MustBePrior(t *testing.T, h w97Host) {
	t.Helper()
	if got := readText(t, h.kept); got != "old stack unit\n" {
		t.Errorf("%s = %q, want its prior bytes back", h.kept, got)
	}
	if st, err := os.Stat(h.kept); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("%s mode: %v, want its prior 0600 back", h.kept, err)
	}
	if _, err := os.Stat(h.added); !os.IsNotExist(err) {
		t.Errorf("%s did not exist before the update and must be deleted by the rollback (%v)", h.added, err)
	}
}

func TestW97AFailedRestartRollbackPutsTheHostFilesBack(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	seedLiveFiles(t, root)
	h := w97SeedHost(t, root)
	restarts := 0
	deps.StackRestart = func() error {
		restarts++
		if restarts == 1 {
			if err := w97RecordAndChange(t, h, false); err != nil {
				return err
			}
			return errors.New("sshd -t: W97-INVALID")
		}
		return nil // the rollback's restart
	}
	task, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps})
	if err == nil || task == nil || task.State == "done" {
		t.Fatalf("a failed restart must fail the update: %v %+v", err, task)
	}
	w97MustBePrior(t, h)
	if restarts != 2 {
		t.Errorf("restarts %d, want 2 (the update's, then the rollback's)", restarts)
	}
}

func TestW97AManualRollbackPutsTheHostFilesBack(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	seedLiveFiles(t, root)
	h := w97SeedHost(t, root)
	first := true
	deps.StackRestart = func() error {
		if first {
			first = false
			return w97RecordAndChange(t, h, false)
		}
		return nil
	}
	task, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps})
	if err != nil || task.State != "done" {
		t.Fatalf("apply: %v %+v", err, task)
	}
	if _, err := os.Stat(filepath.Join(update.PreviousDir(), "host-files", "host.json")); err != nil {
		t.Fatalf("the host record must travel with the point into previous/: %v", err)
	}
	rb := baseDeps(t)
	rb.StackRestart = func() error { return nil }
	if _, err := update.Rollback(update.RollbackOptions{StartedBy: "cli", Deps: rb, Reason: "manual"}); err != nil {
		t.Fatal(err)
	}
	w97MustBePrior(t, h)
}

func TestW97ACorruptHostRecordFailsTheRollback(t *testing.T) {
	root := testRoot(t)
	deps := onN(t, root)
	seedLiveFiles(t, root)
	h := w97SeedHost(t, root)
	first := true
	deps.StackRestart = func() error {
		if first {
			first = false
			if err := w97RecordAndChange(t, h, true); err != nil {
				return err
			}
			return errors.New("restart failed")
		}
		return nil
	}
	task, err := update.Apply(update.ApplyOptions{BundleDir: configBundle(t, root), StartedBy: "test", Deps: deps})
	if err == nil || task == nil {
		t.Fatalf("apply must fail: %v", err)
	}
	raw, _ := json.Marshal(task)
	if !strings.Contains(string(raw), "amastan-stack.service") {
		t.Errorf("a host copy that does not match its record must fail the rollback, naming the file: %s", raw)
	}
	if got := readText(t, h.kept); got == "old stack unit\n" {
		t.Error("bytes that do not match the record must not be written back")
	}
}
