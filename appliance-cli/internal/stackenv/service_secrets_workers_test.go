package stackenv

import (
	"strings"
	"testing"
)

// F-131: content workers get their own files; none of the five sensitive keys.
func TestServiceSecretFilesIncludeContentWorkers(t *testing.T) {
	want := []string{
		"dlp-engine.env",
		"dlp-worker.env",
		"saas-posture-worker.env",
		"mail-engine.env",
	}
	have := map[string]ServiceSecretFile{}
	for _, f := range ServiceSecretFiles {
		have[f.Name] = f
	}
	five := []string{
		"CERT_ROTATOR_API_TOKEN",
		"AUDIT_CHAIN_SIGNING_KEY",
		"AI_DRILL_KEY",
		"KEYCLOAK_ADMIN_PASSWORD",
		"MONGODB_ROOT_PASSWORD",
	}
	for _, name := range want {
		f, ok := have[name]
		if !ok {
			t.Errorf("missing service secrets file %s", name)
			continue
		}
		joined := strings.Join(f.Keys, " ")
		for _, k := range five {
			if strings.Contains(joined, k) {
				t.Errorf("%s must not list %s", name, k)
			}
			for _, d := range f.Derived {
				if d.Key == k || d.From == k {
					t.Errorf("%s derived must not expose %s", name, k)
				}
			}
		}
	}
}

// F-168: sidecar.env carries the directory client secret, not only the master admin password.
func TestSidecarEnvIncludesDirectoryClientSecret(t *testing.T) {
	for _, f := range ServiceSecretFiles {
		if f.Name != "sidecar.env" {
			continue
		}
		joined := strings.Join(f.Keys, ",")
		if !strings.Contains(joined, "KEYCLOAK_DIRECTORY_CLIENT_SECRET") {
			t.Fatalf("sidecar.env must carry KEYCLOAK_DIRECTORY_CLIENT_SECRET; keys=%s", joined)
		}
		return
	}
	t.Fatal("sidecar.env missing from ServiceSecretFiles")
}
