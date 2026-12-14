package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func adminNameEnv(t *testing.T, body string) {
	t.Helper()
	dir := t.TempDir()
	marker := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "runtime.env")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_RUNTIME_ENV_FORCE", p)
}

func TestAdminUINameCommand(t *testing.T) {
	adminNameEnv(t, "SWG_MGMT_IP='10.0.2.15'\nSWG_ADMIN_FQDN='old.example.test'\n")
	var got []string
	setAdminName = func(n string) error { got = append(got, n); return nil }
	orig := setAdminName
	t.Cleanup(func() { setAdminName = orig })

	var out, errb bytes.Buffer
	if code := runAdminUIName(nil, false, &out, &errb); code != 0 || !strings.Contains(out.String(), "Admin UI name: old.example.test (https://old.example.test:8443/)") {
		t.Fatalf("show: code=%d out=%q", code, out.String())
	}
	out.Reset()
	if code := runAdminUIName([]string{"SWG.corp.example"}, false, &out, &errb); code != 0 || !strings.Contains(out.String(), "Done. Admin UI: https://swg.corp.example:8443/") {
		t.Fatalf("set: code=%d out=%q err=%q", code, out.String(), errb.String())
	}
	out.Reset()
	if code := runAdminUIName(nil, true, &out, &errb); code != 0 || !strings.Contains(out.String(), "Done. Admin UI: https://10.0.2.15:8443/") {
		t.Fatalf("clear: code=%d out=%q", code, out.String())
	}
	if strings.Join(got, ",") != "swg.corp.example," {
		t.Fatalf("setter got %q", got)
	}
	if code := runAdminUIName([]string{"swg..x"}, false, &out, &errb); code != 2 {
		t.Fatalf("bad name: code=%d", code)
	}
	if code := runAdminUIName([]string{"swg"}, true, &out, &errb); code != 2 {
		t.Fatalf("name and --clear: code=%d", code)
	}
	setAdminName = func(string) error { return errors.New("restart failed") }
	errb.Reset()
	if code := runAdminUIName([]string{"swg"}, false, &out, &errb); code != 1 || !strings.Contains(errb.String(), "not applied: restart failed") {
		t.Fatalf("failure: code=%d err=%q", code, errb.String())
	}
}
