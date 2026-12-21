package main

import (
	"context"
	"os"
	"strings"
	"testing"

	legacydlp "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/dlptest"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

func reEnrolWithLegacySpool(t *testing.T, block bool) {
	t.Helper()
	dir, b := enrolEnv(t)
	fakeDPAPIForTest(t)
	if err := identity.NewStore().Save(context.Background(), ports.Identity{DeviceID: "dev-old", DeviceToken: "tok-old", Server: "http://192.0.2.1:8010"}); err != nil {
		t.Fatal(err)
	}
	dlptest.WriteLegacyV2(t, state.Dir(), "tok-old", "a.docx", "b.docx")
	unblock := func() {}
	if block {
		unblock = dlptest.BlockCurrentSpool(t, state.Dir())
	}
	srv, _ := enrolServer(t, map[string]string{"ca_sha256": b.Pin.CASHA256, "box_key_sha256": b.Pin.BoxKeySHA256})
	if err := cmdEnroll([]string{"--code", "code-12345678", "--server", srv.URL, "--bundle", dir}); err != nil {
		t.Fatalf("re-enrol must not be blocked by the DLP spool: %v", err)
	}
	unblock()
	id, _ := identity.NewStore().Load(context.Background())
	if id.DeviceToken != "tok-9" {
		t.Fatalf("precondition: re-enrol stores the new token, got %q", id.DeviceToken)
	}
	evs, err := legacydlp.LoadSpoolV2("tok-9")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, ev := range evs {
		got = append(got, ev.FileName)
	}
	if strings.Join(got, ",") != "a.docx,b.docx" {
		t.Fatalf("after re-enrol the spool holds %v, want a.docx,b.docx", got)
	}
	if n, _ := legacydlp.QuarantineCount(); n != 0 {
		t.Fatalf("%d record(s) quarantined", n)
	}
	if _, err := os.Stat(dlptest.LegacyV2Path(state.Dir())); !os.IsNotExist(err) {
		t.Fatalf("legacy spool left behind: %v", err)
	}
}

// Review P3: re-enrol migrates the old token's spool before the new token is stored.
func TestReEnrolMigratesTheSpoolBeforeStoringTheNewToken(t *testing.T) {
	reEnrolWithLegacySpool(t, false)
}

// Review P2 on the enrol path: the migration fails, enrol still completes, nothing is lost.
func TestReEnrolWithFailedMigrationKeepsTheOldRecordsReadable(t *testing.T) {
	reEnrolWithLegacySpool(t, true)
}
