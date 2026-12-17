package priv

import "testing"

func TestUpdateVerbParse(t *testing.T) {
	if err := Parse(VerbUpdateStage, []string{"/var/lib/amastan/update/incoming/x"}); err != nil {
		t.Fatal(err)
	}
	if err := Parse(VerbUpdateApply, []string{"/var/lib/amastan/update/staging/abc"}); err != nil {
		t.Fatal(err)
	}
	if Parse(VerbUpdateApply, []string{"/tmp/evil"}) == nil {
		t.Fatal("expected path refuse")
	}
	if Parse(VerbUpdateApply, []string{"/var/lib/amastan/update/../etc/passwd"}) == nil {
		t.Fatal("expected .. refuse")
	}
	if err := Parse(VerbUpdateRollback, nil); err != nil {
		t.Fatal(err)
	}
	if err := Parse(VerbUpdateBootRecover, nil); err != nil {
		t.Fatal(err)
	}
	if Parse(VerbUpdateRollback, []string{"x"}) == nil {
		t.Fatal("expected no-args")
	}
	found := map[string]bool{}
	for _, v := range AllVerbNames() {
		found[v] = true
	}
	for _, v := range []string{VerbUpdateStage, VerbUpdateApply, VerbUpdateRollback, VerbUpdateBootRecover} {
		if !found[v] {
			t.Fatalf("%s missing from AllVerbNames", v)
		}
	}
}

// W4-U r3 follow-up 2: update-apply / update-rollback name who started them (the task record's
// started_by) from a fixed set; free text, extra arguments and other verbs are refused.
func TestUpdateVerbStartedByArgument(t *testing.T) {
	const path = "/var/lib/amastan/update/upload/0123456789abcdef0123456789abcdef"
	for _, who := range []string{"admin-ui", "cli", "console"} {
		if err := Parse(VerbUpdateApply, []string{path, "--started-by=" + who}); err != nil {
			t.Fatalf("apply %s: %v", who, err)
		}
		if err := Parse(VerbUpdateRollback, []string{"--started-by=" + who}); err != nil {
			t.Fatalf("rollback %s: %v", who, err)
		}
	}
	for _, bad := range [][]string{
		{path, "--started-by=sara.l"},
		{path, "--started-by="},
		{path, "--started-by=admin-ui", "--started-by=cli"},
		{path, "admin-ui"},
		{path, "--started-by=Admin-UI"},
		{"--started-by=admin-ui"},
	} {
		if Parse(VerbUpdateApply, bad) == nil {
			t.Fatalf("apply %q must be refused", bad)
		}
	}
	for _, bad := range [][]string{
		{"--started-by=root"},
		{"--started-by=admin-ui", "--started-by=cli"},
		{"admin-ui"},
	} {
		if Parse(VerbUpdateRollback, bad) == nil {
			t.Fatalf("rollback %q must be refused", bad)
		}
	}
	if Parse(VerbUpdateStage, []string{path, "--started-by=admin-ui"}) == nil {
		t.Fatal("update-stage takes no started-by")
	}
	if Parse(VerbUpdateBootRecover, []string{"--started-by=admin-ui"}) == nil {
		t.Fatal("update-boot-recover takes no started-by")
	}
}
