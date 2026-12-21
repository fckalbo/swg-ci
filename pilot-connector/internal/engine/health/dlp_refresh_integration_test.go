package health

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	legacydlp "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/dlptest"
	enginedlp "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// spoolCheckingRefresh records, at the moment the token is renewed, whether the old token's
// records were already either migrated or covered by a saved legacy key.
type spoolCheckingRefresh struct {
	fakePolicy
	coveredAtRefresh bool
	refreshed        bool
}

func (p *spoolCheckingRefresh) RefreshDeviceToken(context.Context, string) (string, error) {
	p.refreshed = true
	_, v2err := os.Stat(dlptest.LegacyV2Path(state.Dir()))
	keyRaw, _ := os.ReadFile(filepath.Join(state.Dir(), "dlp-spool.key"))
	p.coveredAtRefresh = os.IsNotExist(v2err) || strings.Contains(string(keyRaw), "legacy")
	return jwtExp(time.Now().UTC().Add(30 * 24 * time.Hour).Unix()), nil
}

func dlpFakeDPAPI(t *testing.T) {
	t.Helper()
	identity.SetProtectorsForTest(
		func(plain []byte) ([]byte, error) { return append([]byte("DPAPI:"), plain...), nil },
		func(blob []byte) ([]byte, error) { return blob[len("DPAPI:"):], nil },
	)
	t.Cleanup(identity.ClearProtectorsForTest)
}

func refreshTick(t *testing.T, block bool) (*spoolCheckingRefresh, string) {
	t.Helper()
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	t.Setenv("PILOT_FORCE_TOKEN_REFRESH", "1")
	dlpFakeDPAPI(t)
	ctx := context.Background()
	store := identity.NewStore()
	old := jwtExp(time.Now().UTC().Add(48 * time.Hour).Unix())
	if err := store.Save(ctx, ports.Identity{DeviceID: "d", DeviceToken: old, Server: "https://192.0.2.1:8443"}); err != nil {
		t.Fatal(err)
	}
	dlptest.WriteLegacyV2(t, state.Dir(), old, "a.docx", "b.docx")
	unblock := func() {}
	if block {
		unblock = dlptest.BlockCurrentSpool(t, state.Dir())
	}
	pol := &spoolCheckingRefresh{}
	r := &Reconciler{
		Clients:  staticPolicy{pol},
		Identity: store,
		DLP:      enginedlp.NewEngine(store, staticPolicy{pol}),
	}
	if err := r.Once(ctx); err != nil {
		t.Fatal(err)
	}
	unblock()
	id, _ := store.Load(ctx)
	if !pol.refreshed || id.DeviceToken == old {
		t.Fatal("precondition: the tick must renew the token (refresh is never blocked)")
	}
	return pol, id.DeviceToken
}

func spoolNames(t *testing.T, token string) string {
	t.Helper()
	evs, err := legacydlp.LoadSpoolV2(token)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, ev := range evs {
		out = append(out, ev.FileName)
	}
	return strings.Join(out, ",")
}

// Review P3: on the reconcile refresh path the old token's spool is migrated before the new token
// is stored.
func TestRefreshMigratesTheSpoolBeforeStoringTheNewToken(t *testing.T) {
	pol, newTok := refreshTick(t, false)
	if !pol.coveredAtRefresh {
		t.Fatal("the legacy spool was neither migrated nor keyed before the token was renewed")
	}
	if got := spoolNames(t, newTok); got != "a.docx,b.docx" {
		t.Fatalf("spool under the new token holds %q", got)
	}
}

// Review P2 on the refresh path: the migration fails, the token is renewed anyway, nothing is lost.
func TestRefreshWithFailedMigrationKeepsTheOldRecordsReadable(t *testing.T) {
	pol, newTok := refreshTick(t, true)
	if !pol.coveredAtRefresh {
		t.Fatal("the old token's spool key was not saved before the token was renewed")
	}
	if got := spoolNames(t, newTok); got != "a.docx,b.docx" {
		t.Fatalf("spool under the new token holds %q, want a.docx,b.docx", got)
	}
	if n, _ := legacydlp.QuarantineCount(); n != 0 {
		t.Fatalf("%d record(s) quarantined", n)
	}
}
