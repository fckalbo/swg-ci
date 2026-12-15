package tasks

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func TestWriteHostRecordRedactsPlantedSecretsAndLogs(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "priv.log")
	marker := filepath.Join(dir, "disposable-vm-test")
	if err := os.WriteFile(marker, []byte("1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	diskencrypt.SetDisposableMarkerPathForTest(marker)
	t.Cleanup(diskencrypt.ClearDisposableMarkerOverrideForTest)
	t.Setenv("AMASTAN_PRIV_AUDIT", logPath)

	secret := "sk-live-PLANTED_HOST_WRITE_9f3a"
	rec := Record{
		ID:        "t-host-secret",
		Kind:      "disk.encrypt",
		State:     StateFailed,
		StartedBy: "appliance",
		Source:    "host",
		Title:     I18n{Key: "task.title.diskEncrypt"},
		Now: &I18n{
			Key:    "task.now.jobMessage",
			Params: map[string]any{"message": "token=" + secret},
		},
		Error: &ErrorInfo{
			Detail: "password=SuperSecretHost99 Bearer planted-host-bearer -----BEGIN PRIVATE KEY-----\nHOSTKEY\n-----END PRIVATE KEY-----",
		},
		Visibility: []string{"admin", "superadmin", "auditor"},
	}
	path, err := WriteHostRecord(dir, rec)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := string(raw)
	for _, needle := range []string{secret, "SuperSecretHost99", "planted-host-bearer", "HOSTKEY"} {
		if strings.Contains(body, needle) {
			t.Fatalf("planted secret %q still in host task file:\n%s", needle, body)
		}
	}
	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	audit, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("expected a task line in priv.log: %v", err)
	}
	line := string(audit)
	if !strings.Contains(line, "task") || !strings.Contains(line, "t-host-secret") {
		t.Fatalf("priv.log missing task line, got %q", line)
	}
	for _, needle := range []string{secret, "SuperSecretHost99", "planted-host-bearer", "HOSTKEY"} {
		if strings.Contains(line, needle) {
			t.Fatalf("planted secret %q leaked into priv.log: %q", needle, line)
		}
	}
}
