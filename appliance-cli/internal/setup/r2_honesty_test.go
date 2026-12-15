package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/answers"
)

func TestAnswersIgnoredNoticeCalledFromRun(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("run.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "AnswersIgnoredNotice") {
		t.Fatal("runFromAnswers must call AnswersIgnoredNotice so dropped SMTP/SIEM answers show one line")
	}
}

func TestAnswersIgnoredNoticeNamesDroppedFields(t *testing.T) {
	f := answers.Example()
	f.Alerts.SMTPHost = "smtp.example.test"
	f.Alerts.SIEMTarget = "10.0.0.9:514"
	f.Directory.BaseDN = "dc=example,dc=test"
	notice := AnswersIgnoredNotice(f)
	if notice == "" {
		t.Fatal("expected one-line notice for ignored smtp/siem/base_dn")
	}
	for _, want := range []string{"alerts.smtp_host", "alerts.siem_target", "directory.base_dn", "note: ignored"} {
		if !strings.Contains(notice, want) {
			t.Fatalf("notice %q missing %q", notice, want)
		}
	}
}

func TestValidateDirectoryDoesNotRequireBaseDN(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Directory.Skipped = false
	d.Directory.URL = "ldaps://dc.example.test:636"
	d.Directory.BaseDN = ""
	if !CanAdvance(StepDirectory, d) {
		t.Fatalf("BaseDN must not be required when Setup no longer collects it: %+v", ValidateStep(StepDirectory, d))
	}
}

func TestValidateAlertsDoesNotRequireSMTPOrSIEM(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	d.Alerts.Skipped = false
	d.Alerts.SMTPHost = ""
	d.Alerts.SIEMTarget = ""
	if !CanAdvance(StepAlerts, d) {
		t.Fatalf("SMTP/SIEM must not be required when Setup no longer collects them: %+v", ValidateStep(StepAlerts, d))
	}
}
