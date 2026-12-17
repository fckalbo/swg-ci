package priv

import "testing"

// proof33 Lite run 5 (DRILL-UPDATE.apply): a release version may carry a build suffix (r1.1.0+1,
// build-qcow2.sh release_version_ok), so bundles are named amastan-update-<edition>-r1.1.0+1.d.
// updatePathRe allowed only [a-zA-Z0-9._/-]: every +N update was refused by amastan-priv.
func TestUpdatePathsAcceptTheReleaseBuildSuffix(t *testing.T) {
	ok := []string{
		"/var/lib/amastan/update/drop/p33/good/amastan-update-lite-r1.1.0+1.d",
		"/var/lib/amastan/update/incoming/amastan-update-community-r1.2.0+12.d",
	}
	for _, p := range ok {
		if err := Parse(VerbUpdateApply, []string{p, UpdateStartedByArg(UpdateStartedByCLI)}); err != nil {
			t.Fatalf("update-apply %s: %v", p, err)
		}
		if err := Parse(VerbUpdateStage, []string{p}); err != nil {
			t.Fatalf("update-stage %s: %v", p, err)
		}
	}
	bad := []string{
		"/var/lib/amastan/update/../../etc/x+1",
		"/var/lib/amastan/update/a b+1",
		"/var/lib/amastan/update/a;b",
		"/var/lib/amastan/update/a$b",
		"/var/lib/amastan/update//a+1",
		"/var/lib/amastan/updatex/a+1",
		"/etc/amastan-update-lite-r1.1.0+1.d",
	}
	for _, p := range bad {
		if err := Parse(VerbUpdateApply, []string{p}); err == nil {
			t.Fatalf("update-apply %q must be refused", p)
		}
	}
}
