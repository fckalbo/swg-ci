package agent

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/breakglass"
)

func bundleBody(t *testing.T, bundle, sig string) string {
	t.Helper()
	b, err := json.Marshal(map[string]string{"bundle": bundle, "signature": sig})
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSSHBundleUpload(t *testing.T) {
	f := newFixture(t, "")
	var got [][2]string
	f.srv.cfg.SSHInstall = func(b, s []byte) error {
		got = append(got, [2]string{string(b), string(s)})
		f.report = &breakglass.StatusReport{Active: true, CaseID: "SUP-7", NotAfter: "2026-11-25T12:00:00Z"}
		return nil
	}
	code, out := f.do(t, http.MethodPost, "/v1/ssh/bundle", bundleBody(t, `{"version":1}`, "c2ln\n"))
	if code != 200 || out["open"] != true || out["case_id"] != "SUP-7" {
		t.Fatalf("install: %d %v", code, out)
	}
	if len(got) != 1 || got[0][0] != `{"version":1}` || got[0][1] != "c2ln\n" {
		t.Fatalf("SSHInstall got %v", got)
	}
}

func TestSSHBundleRefusals(t *testing.T) {
	f := newFixture(t, "")
	calls := 0
	f.srv.cfg.SSHInstall = func(b, s []byte) error { calls++; return breakglass.RefuseWrongAppliance }
	code, out := f.do(t, http.MethodPost, "/v1/ssh/bundle", bundleBody(t, `{}`, "x"))
	if code != http.StatusBadRequest || !strings.Contains(out["detail"].(string), "another appliance") {
		t.Fatalf("wrong appliance: %d %v", code, out)
	}
	f.srv.cfg.SSHInstall = func(b, s []byte) error {
		calls++
		return &breakglass.ActiveWindowError{NotAfter: "2026-11-25T12:00:00Z"}
	}
	if code, out := f.do(t, http.MethodPost, "/v1/ssh/bundle", bundleBody(t, `{}`, "x")); code != http.StatusBadRequest || !strings.Contains(out["detail"].(string), "already open") {
		t.Fatalf("active window: %d %v", code, out)
	}
	f.srv.cfg.SSHInstall = func(b, s []byte) error { calls++; return errors.New("unmask ssh.socket: exit 1") }
	if code, _ := f.do(t, http.MethodPost, "/v1/ssh/bundle", bundleBody(t, `{}`, "x")); code != http.StatusServiceUnavailable {
		t.Fatalf("host failure: %d", code)
	}
	before := calls
	for _, body := range []string{
		`{}`, bundleBody(t, "", "x"), bundleBody(t, "{}", ""), `{"bundle":"{}","signature":"x","extra":1}`,
		bundleBody(t, strings.Repeat("a", maxBundleJSON+1), "x"), bundleBody(t, "{}", strings.Repeat("a", maxBundleSig+1)),
	} {
		if code, _ := f.do(t, http.MethodPost, "/v1/ssh/bundle", body); code < 400 || code >= 500 {
			t.Fatalf("%.60s: got %d", body, code)
		}
	}
	if calls != before {
		t.Fatal("bad requests reached install")
	}
}
