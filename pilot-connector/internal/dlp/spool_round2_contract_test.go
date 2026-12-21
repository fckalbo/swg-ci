package dlp

import (
	"bytes"
	"errors"
	"os"
	"testing"
)

// Drops from the full quarantine are counted: every record is either kept or counted.
func TestQuarantineDropsAreCounted(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	var buf bytes.Buffer
	for i := 0; i < 96; i++ {
		_ = writeFrame(&buf, bytes.Repeat([]byte{byte(i + 1)}, 64<<10))
	}
	if err := os.WriteFile(quarantinePath(), buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	_ = AppendSpoolV2("tok", Event{FileName: "x"})
	corruptLastRecord(t)
	if _, err := LoadSpoolV2("tok"); err != nil {
		t.Fatal(err)
	}
	kept, _ := QuarantineCount()
	dropped, _ := QuarantineDroppedCount()
	if dropped == 0 || kept+dropped != 97 {
		t.Fatalf("kept %d + dropped %d, want 97 with some dropped", kept, dropped)
	}
	if raw, _ := os.ReadFile(quarantineDroppedPath()); !bytes.Contains(raw, []byte(`"dropped"`)) {
		t.Fatalf("drop counter must persist across restarts: %s", raw)
	}
}

func TestUnwritableQuarantineCountsTheRecordAsDropped(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	_ = AppendSpoolV2("tok", Event{FileName: "bad"})
	corruptLastRecord(t)
	if err := os.Mkdir(quarantinePath(), 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadSpoolV2("tok"); err != nil {
		t.Fatal(err)
	}
	if n, _ := QuarantineDroppedCount(); n != 1 {
		t.Fatalf("dropped = %d, want 1", n)
	}
}

func TestLockFlushIsExclusive(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	unlock, err := LockFlush()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := LockFlush(); !errors.Is(err, ErrFlushBusy) {
		t.Fatalf("second lock: %v, want ErrFlushBusy", err)
	}
	if _, err := FlushSpool("http://127.0.0.1:1", "tok"); !errors.Is(err, ErrFlushBusy) {
		t.Fatalf("flush while locked: %v, want ErrFlushBusy", err)
	}
	unlock()
	unlock2, err := LockFlush()
	if err != nil {
		t.Fatalf("lock after release: %v", err)
	}
	unlock2()
}
