package setup

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

func TestValidateCertsAcceptsCAIssuedAdminUI(t *testing.T) {
	issues := validateCerts(CertsDraft{Inspection: "generate", AdminUI: "ca-issued"})
	if len(issues) != 0 {
		t.Fatalf("ca-issued: unexpected issues %v", issues)
	}
}

func TestValidateCertsRejectsLegacySelfSignedLabel(t *testing.T) {
	issues := validateCerts(CertsDraft{Inspection: "generate", AdminUI: "self-signed"})
	if len(issues) == 0 {
		t.Fatal("self-signed should no longer validate")
	}
	if !strings.Contains(issues[0].Message, "ca-issued") {
		t.Fatalf("message %q", issues[0].Message)
	}
}

func TestCertAdminUILabel(t *testing.T) {
	cat, err := ui.LoadCatalog(ui.LangEN)
	if err != nil {
		t.Fatal(err)
	}
	got := certAdminUILabel("ca-issued", cat)
	if got == "" || got == "ca-issued" {
		t.Fatalf("display label %q", got)
	}
	if !strings.Contains(strings.ToLower(got), "ca") {
		t.Fatalf("label %q should mention CA", got)
	}
}
