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
