package dlp

import (
	"bytes"
	"os"
	"strings"
	"testing"
)

// The spool key is created once, kept across calls, and stored only in protected form when a
// protector (DPAPI on Windows) is available, like device_token_enc.
func TestSpoolKeyIsStableAndProtected(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	k1, err := loadOrCreateSpoolKey()
	if err != nil {
		t.Fatal(err)
	}
	k2, err := loadOrCreateSpoolKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(k1) != spoolKeyLen || !bytes.Equal(k1, k2) {
		t.Fatal("spool key must be created once and kept")
	}
	raw, err := os.ReadFile(spoolKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"key_enc"`) || strings.Contains(string(raw), `"key":`) {
		t.Fatalf("spool key file must hold only the protected key: %s", raw)
	}
}

// A key file that cannot be opened is never replaced (that would orphan every record under it).
func TestUnreadableSpoolKeyIsNotReplaced(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	if err := os.WriteFile(spoolKeyPath(), []byte(`{"v":1,"key_enc":"bm90LWRwYXBp"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(spoolKeyPath())
	if err := AppendSpoolV2("tok", Event{FileName: "x"}); err == nil {
		t.Fatal("append must fail while the spool key cannot be opened")
	}
	after, _ := os.ReadFile(spoolKeyPath())
	if !bytes.Equal(before, after) {
		t.Fatal("the unreadable spool key file was replaced")
	}
}

func TestQuarantineCountReportsUnreadableRecords(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	writeLegacyV2(t, "tok-gone", Event{FileName: "a"}, Event{FileName: "b"})
	if n, _ := QuarantineCount(); n != 0 {
		t.Fatalf("quarantine = %d before any read", n)
	}
	evs, err := LoadSpoolV2("tok-now")
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 0 {
		t.Fatalf("records under an unknown token must not be returned: %v", names(evs))
	}
	if n, err := QuarantineCount(); err != nil || n != 2 {
		t.Fatalf("quarantine = %d, %v; want 2", n, err)
	}
	if _, err := os.Stat(spoolV2Path()); !os.IsNotExist(err) {
		t.Fatalf("legacy spool must be gone once its records are moved: %v", err)
	}
}

// The v1 spool (one sealed blob, token-derived key) is migrated the same way.
func TestLegacyV1SpoolMigratesWithTheCurrentToken(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	if err := AppendSpool("tok-old", Event{FileName: "v1.docx"}); err != nil {
		t.Fatal(err)
	}
	if err := MigrateSpool("tok-old"); err != nil {
		t.Fatal(err)
	}
	got, err := LoadSpoolV2("tok-new")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names(got), ",") != "v1.docx" {
		t.Fatalf("after migration and renewal the spool holds %v", names(got))
	}
	if _, err := os.Stat(spoolPath()); !os.IsNotExist(err) {
		t.Fatalf("v1 spool must be gone once migrated: %v", err)
	}
}

// A flush whose snapshot prefix changed (another flush committed first) removes nothing.
func TestCommitRefusesAChangedPrefix(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	_ = AppendSpoolV2("tok", Event{FileName: "a"})
	snapA, err := SnapshotSpool("tok")
	if err != nil {
		t.Fatal(err)
	}
	snapB, _ := SnapshotSpool("tok")
	if err := CommitSpool(snapA); err != nil {
		t.Fatal(err)
	}
	_ = AppendSpoolV2("tok", Event{FileName: "b"})
	if err := CommitSpool(snapB); err == nil {
		t.Fatal("a stale snapshot must not trim the spool")
	}
	left, _ := LoadSpoolV2("tok")
	if strings.Join(names(left), ",") != "b" {
		t.Fatalf("spool holds %v, want b", names(left))
	}
}
