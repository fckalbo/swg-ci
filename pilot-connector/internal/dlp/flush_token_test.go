package dlp

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// fakeDPAPI stands in for Windows DPAPI so identity.Save writes device_token_enc only (F-208).
func fakeDPAPI(t *testing.T) {
	t.Helper()
	identity.SetProtectorsForTest(
		func(plain []byte) ([]byte, error) { return append([]byte("DPAPI:"), plain...), nil },
		func(blob []byte) ([]byte, error) {
			if !bytes.HasPrefix(blob, []byte("DPAPI:")) {
				return nil, errors.New("bad DPAPI blob")
			}
			return blob[len("DPAPI:"):], nil
		},
	)
	t.Cleanup(identity.ClearProtectorsForTest)
}

// W5 WIN11 sitting: after W4-Q (F-208) an enrolled PC keeps only the protected token. The DLP
// flush read the clear field, said "not enrolled" and never sent the spool.
func TestFlushFromStateUsesTheProtectedToken(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)

	var mu sync.Mutex
	var gotAuth []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		gotAuth = append(gotAuth, r.URL.Path+" "+r.Header.Get("Authorization"))
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"accepted":1}`))
	}))
	defer srv.Close()

	if err := identity.NewStore().Save(context.Background(), ports.Identity{
		DeviceID: "dev-1", DeviceToken: "tok-protected", Server: srv.URL,
	}); err != nil {
		t.Fatal(err)
	}
	st, err := state.Load()
	if err != nil {
		t.Fatal(err)
	}
	if st.DeviceToken != "" || len(st.DeviceTokenEnc) == 0 {
		t.Fatalf("precondition: want protected token only, got clear=%q enc=%d", st.DeviceToken, len(st.DeviceTokenEnc))
	}
	if err := AppendSpoolV2("tok-protected", Event{Path: `C:\Users\u\report.docx`, FileName: "report.docx"}); err != nil {
		t.Fatal(err)
	}

	n, err := FlushFromState()
	if err != nil {
		t.Fatalf("FlushFromState on an enrolled PC: %v", err)
	}
	if n != 1 {
		t.Fatalf("accepted = %d, want 1", n)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(gotAuth) != 1 || gotAuth[0] != "/pilot/dlp/events Bearer tok-protected" {
		t.Fatalf("requests = %q", gotAuth)
	}
}

func TestFlushFromStateStillRefusesWithoutEnrolment(t *testing.T) {
	t.Setenv("PILOT_STATE_DIR", t.TempDir())
	fakeDPAPI(t)
	if _, err := FlushFromState(); err == nil {
		t.Fatal("FlushFromState with no enrolment must fail")
	}
}
