package stackenv

import "testing"

func TestPrepareGoblinSetsContainerHopPathsAndRBI(t *testing.T) {
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	install := LinkInstallRootForTest(t, repo)
	vars := SecretVars{
		"SWG_PACK":         "community",
		"RBI_MAX_SESSIONS": "10",
	}
	if err := PrepareGoblinApplianceForSetup(install, "192.0.2.11", "192.0.2.10", vars); err != nil {
		t.Fatal(err)
	}
	if vars["GOBLIN_HOP_TOKEN_FILE"] != "/config/goblin/hop-token" {
		t.Fatalf("hop token path: %q", vars["GOBLIN_HOP_TOKEN_FILE"])
	}
	if vars["RBI_MAX_SESSIONS"] != vars["GOBLIN_MAX_SESSIONS"] {
		t.Fatalf("rbi %q != goblin %q", vars["RBI_MAX_SESSIONS"], vars["GOBLIN_MAX_SESSIONS"])
	}
}

func TestEffectiveGoblinSeatCapRejectsZero(t *testing.T) {
	if effectiveGoblinSeatCap(SecretVars{"GOBLIN_MAX_SESSIONS": "0", "RBI_MAX_SESSIONS": "10"}) != 0 {
		t.Fatal("expected 0")
	}
}

func TestCapGoblinMaxSessions(t *testing.T) {
	if CapGoblinMaxSessions("99", "10") != 10 {
		t.Fatal()
	}
	if CapGoblinMaxSessions("3", "10") != 3 {
		t.Fatal()
	}
	if CapGoblinMaxSessions() != 10 {
		t.Fatal()
	}
}
