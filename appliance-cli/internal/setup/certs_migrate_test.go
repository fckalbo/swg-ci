package setup

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/answers"
)

func TestDraftFromAnswersNormalizesSelfSignedAdminUI(t *testing.T) {
	f := answers.Example()
	f.Certificates.AdminUI = "self-signed"
	d := DraftFromAnswers(f, GoldenHardware())
	if d.Certs.AdminUI != "ca-issued" {
		t.Fatalf("AdminUI=%q want ca-issued", d.Certs.AdminUI)
	}
	if issues := validateCerts(d.Certs); len(issues) != 0 {
		t.Fatalf("migrated draft should validate: %v", issues)
	}
}

func TestRestoreDraftNormalizesSelfSignedAdminUI(t *testing.T) {
	fresh := GoldenDraft(GoldenHardware())
	saved := savedDraft{
		Version: savedDraftVersion,
		Certs:   CertsDraft{Inspection: "generate", AdminUI: "self-signed"},
	}
	d, _ := restoreDraft(fresh, saved)
	if d.Certs.AdminUI != "ca-issued" {
		t.Fatalf("AdminUI=%q want ca-issued", d.Certs.AdminUI)
	}
	if issues := validateCerts(d.Certs); len(issues) != 0 {
		t.Fatalf("restored draft should validate: %v", issues)
	}
}

func TestValidateCertsStillRejectsNewSelfSignedInput(t *testing.T) {
	issues := validateCerts(CertsDraft{Inspection: "generate", AdminUI: "self-signed"})
	if len(issues) == 0 {
		t.Fatal("new self-signed choice must remain invalid")
	}
	if !strings.Contains(issues[0].Message, "ca-issued") {
		t.Fatalf("message %q", issues[0].Message)
	}
}

func TestLoadDraftMigratesSelfSignedAdminUI(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "setup-draft.json")
	body, err := json.Marshal(savedDraft{
		Version: savedDraftVersion,
		Certs:   CertsDraft{Inspection: "generate", AdminUI: "self-signed"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	s, ok := LoadDraft(path)
	if !ok {
		t.Fatal("LoadDraft failed")
	}
	fresh := GoldenDraft(GoldenHardware())
	d, _ := restoreDraft(fresh, s)
	if d.Certs.AdminUI != "ca-issued" {
		t.Fatalf("AdminUI=%q want ca-issued", d.Certs.AdminUI)
	}
}
