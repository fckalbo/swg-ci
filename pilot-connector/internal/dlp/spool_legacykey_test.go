package dlp

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/dlptest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Round 3 (review P2): the migration fails (disk full), the token changes anyway (refresh and
// enrol must not be blocked), then a later migration succeeds. No record may be lost: the old
// token's spool key was kept as a legacy key, never the token itself.
func TestFailedMigrationThenTokenChangeLosesNothing(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	dlptest.WriteLegacyV2(t, state.Dir(), "tok-old-secret", "a.docx", "b.docx")
	unblock := dlptest.BlockCurrentSpool(t, state.Dir())

	if err := MigrateSpool("tok-old-secret"); err == nil {
		t.Fatal("precondition: the migration must fail while the spool cannot be written")
	}
	// The token changes now; the old one is gone. Space comes back.
	unblock()

	got, err := LoadSpoolV2("tok-new")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(names(got), ",") != "a.docx,b.docx" {
		t.Fatalf("after the retry the spool holds %v, want a.docx,b.docx", names(got))
	}
	if n, _ := QuarantineCount(); n != 0 {
		t.Fatalf("%d record(s) quarantined; the legacy key must open them", n)
	}
	if _, err := os.Stat(spoolV2Path()); !os.IsNotExist(err) {
		t.Fatalf("legacy spool must be gone after the successful retry: %v", err)
	}
	raw, err := os.ReadFile(spoolKeyPath())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("tok-old-secret")) {
		t.Fatal("the device token itself must never be stored in the spool key file")
	}
	if bytes.Contains(raw, []byte("legacy")) {
		t.Fatalf("legacy keys must be dropped once their records are migrated: %s", raw)
	}
}
