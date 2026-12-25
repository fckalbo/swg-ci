package stackenv

// W9-SEC1 R5 (ledger W9-6 REBASE + Q5, P2): an empty ADMIN_UI_SCHEME is refused, never guessed as
// http. An update rebuild or a module switch on a runtime.env that lost the key would otherwise drop
// the HTTPS overlay and move the console to http :8080. Setup passes its constant.

import (
	"strings"
	"testing"
)

const schemeNotSet = "ADMIN_UI_SCHEME is not set in runtime.env; Setup writes it"

func TestAnEmptySchemeIsRefusedNotGuessed(t *testing.T) {
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	for _, scheme := range []string{"", "  "} {
		cmd, _, err := CommunityComposeAndModules(repo, "community", scheme, "")
		if err == nil || !strings.Contains(err.Error(), schemeNotSet) {
			t.Fatalf("scheme %q: err %v, argv %q; want %q", scheme, err, cmd, schemeNotSet)
		}
		if _, _, err := CommunityComposeAndModulesStored(repo, "community", scheme, "", "1"); err == nil ||
			!strings.Contains(err.Error(), schemeNotSet) {
			t.Fatalf("stored, scheme %q: err %v; want %q", scheme, err, schemeNotSet)
		}
	}
}

func TestTheSchemeIsCheckedBeforeAnythingElse(t *testing.T) {
	_, _, err := CommunityComposeAndModules(t.TempDir(), "community", "", "")
	if err == nil || !strings.Contains(err.Error(), schemeNotSet) {
		t.Fatalf("err %v; want %q", err, schemeNotSet)
	}
}

func TestAnExplicitSchemeStillBuilds(t *testing.T) {
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	for scheme, overlay := range map[string]bool{"http": false, "https": true} {
		cmd, _, err := CommunityComposeAndModules(repo, "community", scheme, "")
		if err != nil {
			t.Fatalf("%s: %v", scheme, err)
		}
		if strings.Contains(cmd, "compose/admin-ui-https.yml") != overlay {
			t.Fatalf("%s: HTTPS overlay %v in %s", scheme, !overlay, cmd)
		}
	}
}
