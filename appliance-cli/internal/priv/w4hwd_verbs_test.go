package priv

import "testing"

func TestGrowRootVerbAllowlisted(t *testing.T) {
	if err := Parse(VerbGrowRoot, nil); err != nil {
		t.Fatalf("grow-root: %v", err)
	}
	if err := Parse(VerbGrowRoot, []string{"extra"}); err == nil {
		t.Fatal("grow-root must refuse arguments")
	}
}

func TestDataDiskEnrolVerbAllowlisted(t *testing.T) {
	if err := Parse(VerbDataDiskEnrol, []string{"/dev/sdb"}); err != nil {
		t.Fatalf("data-disk-enrol: %v", err)
	}
	if err := Parse(VerbDataDiskEnrol, nil); err == nil {
		t.Fatal("data-disk-enrol needs a device")
	}
	if err := Parse(VerbDataDiskEnrol, []string{"sdb"}); err == nil {
		t.Fatal("data-disk-enrol must require /dev/…")
	}
}
