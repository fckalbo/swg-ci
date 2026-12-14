package setup

import (
	"testing"
)

func TestValidateStorageRejectsAckWithoutEnrolment(t *testing.T) {
	issues := validateStorage(StorageDraft{
		DataDisk:      "/dev/sdb",
		DiskEncAck:    true,
		RetentionDays: 90,
		BackupType:    "local",
		BackupPath:    "/var/lib/amastan/backup",
		Schedule:      "0 2 * * *",
		Keep:          14,
	}, PackCommunityStandard)
	for _, iss := range issues {
		if iss.Field == "disk_enc" && iss.Level == "error" {
			return
		}
	}
	t.Fatal("expected disk_enc error for ack without enrolment")
}
