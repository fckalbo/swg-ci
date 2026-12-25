package stackenv

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func requireDockerCompose(t *testing.T) {
	t.Helper()
	if os.Getenv("AMASTAN_DOCKER_BIN") != "" {
		return
	}
	if !dockerComposeAvailable() {
		t.Skip("docker not installed")
	}
}

func TestDotenvValuesSurviveComposeInterpolation(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	requireDockerCompose(t)
	repo, err := FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	AssertRepoDotenvAbsent(t, repo)
	installRoot := LinkInstallRootForTest(t, repo)
	gen, err := GenerateSecrets(SecretVars{}, "192.0.2.10", "192.0.2.11")
	if err != nil {
		t.Fatal(err)
	}
	hash, err := HashAdminPassword("CorrectHorseBattery1")
	if err != nil {
		t.Fatal(err)
	}
	gen["ADMIN_PASSWORD_HASH"] = hash
	sku, err := LoadSKUEnv(installRoot, "community-standard")
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range sku {
		gen[k] = v
	}
	installFakeReleaseEnv(t, &gen)
	if err := MergeReleaseEnv(gen); err != nil {
		t.Fatal(err)
	}
	if err := PrepareGoblinApplianceForSetup(installRoot, "192.0.2.10", "192.0.2.11", gen); err != nil {
		t.Fatal(err)
	}
	if err := EnsureComposeInterpolation(installRoot, gen); err != nil {
		t.Fatal(err)
	}
	envFile := filepath.Join(t.TempDir(), ".env")
	installStackDotenvForTest(t, installRoot, envFile, gen)
	round, err := ParseDotenv(envFile)
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range gen {
		if round[k] != want {
			t.Fatalf("%s: roundtrip %q != %q", k, round[k], want)
		}
	}
	cmd, err := CommunityComposeCmd(installRoot, "community-standard")
	if err != nil {
		t.Fatal(err)
	}
	j, err := ComposeConfigJSON(installRoot, cmd, envFile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(repo, ".env")); err == nil {
		t.Fatal("compose validate must not create repo checkout .env")
	}
	if err := ComposeJSONServiceEnv(j, "sidecar-a", "ADMIN_PASSWORD_HASH", hash); err != nil {
		t.Fatal(err)
	}
	if err := ComposeJSONServiceEnv(j, "sidecar-a", "REDIS_PASSWORD", gen["REDIS_PASSWORD"]); err != nil {
		t.Fatal(err)
	}
	if err := ComposeJSONServiceEnv(j, "redis-master", "REDIS_PASSWORD", gen["REDIS_PASSWORD"]); err != nil {
		t.Fatal(err)
	}
	// W2-L: Keycloak only when SSO is on. This .env has no SWG_SSO_ENABLED (off): no keycloak*
	// service in the model. With the switch on (exactly 1) the product's own reader adds the sso
	// profile, and Keycloak gets its heap from the SKU and its secrets from secrets/keycloak.env
	// as the Go writer wrote it for this install root.
	for _, svc := range []string{"keycloak", "keycloak-init", "keycloak-db"} {
		if ok, err := composeJSONHasService(j, svc); err != nil || ok {
			t.Fatalf("SSO off: %s rendered (err %v)", svc, err)
		}
	}
	t.Setenv("SWG_SSO_ENABLED", "1")
	cmdSSO, err := CommunityComposeCmd(installRoot, "community-standard")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(" "+cmdSSO+" ", " --profile sso ") {
		t.Fatalf("SWG_SSO_ENABLED=1 did not add the sso profile: %s", cmdSSO)
	}
	if strings.Contains(" "+cmd+" ", " --profile sso ") {
		t.Fatalf("the sso profile is in the argv although the switch is off: %s", cmd)
	}
	jSSO, err := ComposeConfigJSON(installRoot, cmdSSO, envFile)
	if err != nil {
		t.Fatal(err)
	}
	for _, svc := range []string{"keycloak", "keycloak-init", "keycloak-db"} {
		if ok, err := composeJSONHasService(jSSO, svc); err != nil || !ok {
			t.Fatalf("SSO on: %s not rendered (err %v)", svc, err)
		}
	}
	if heap := sku["JAVA_OPTS_KC_HEAP"]; heap != "" {
		if err := ComposeJSONServiceEnv(jSSO, "keycloak", "JAVA_OPTS_KC_HEAP", heap); err != nil {
			t.Fatal(err)
		}
	}
	for svc, vars := range map[string]map[string]string{
		"keycloak": {
			"KC_DB_PASSWORD":              gen["KEYCLOAK_DB_PASSWORD"],
			"KEYCLOAK_ADMIN_PASSWORD":     gen["KEYCLOAK_ADMIN_PASSWORD"],
			"KC_BOOTSTRAP_ADMIN_PASSWORD": gen["KEYCLOAK_ADMIN_PASSWORD"],
			"KEYCLOAK_ADMIN":              "admin",
		},
		"keycloak-init": {"KEYCLOAK_ADMIN_PASSWORD": gen["KEYCLOAK_ADMIN_PASSWORD"]},
		"keycloak-db":   {"POSTGRES_PASSWORD": gen["KEYCLOAK_DB_PASSWORD"]},
	} {
		for k, want := range vars {
			if want == "" {
				t.Fatalf("GenerateSecrets: nothing to check for %s", k)
			}
			if err := ComposeJSONServiceEnv(jSSO, svc, k, want); err != nil {
				t.Fatalf("%s does not get %s from its secrets file: %v", svc, k, err)
			}
		}
	}
	// Community: the sidecar reaches the mail engine with the generated token (rc13 ST-14).
	if gen["MAIL_ENGINE_TOKEN"] == "" {
		t.Fatal("GenerateSecrets: no MAIL_ENGINE_TOKEN")
	}
	for _, svc := range []string{"sidecar-a", "mail-engine"} {
		if err := ComposeJSONServiceEnv(j, svc, "MAIL_ENGINE_TOKEN", gen["MAIL_ENGINE_TOKEN"]); err != nil {
			t.Fatal(err)
		}
	}
	if err := ComposeJSONServiceEnv(j, "sidecar-a", "MAIL_ENGINE_URL", "http://mail-engine:8000"); err != nil {
		t.Fatal(err)
	}
	if err := ComposeJSONServiceEnv(j, "dlp-engine", "DLP_ENGINE_INTERNAL_TOKEN", gen["DLP_ENGINE_INTERNAL_TOKEN"]); err != nil {
		// dlp-engine only with mod-dlp profile; when absent, hash roundtrip still proved above.
		if !strings.Contains(err.Error(), "service \"dlp-engine\" missing") {
			t.Fatal(err)
		}
	}
}

func TestUnquoteSkuEnvQuotes(t *testing.T) {
	if UnquoteDotenvValue(`'-Xms256m -Xmx384m'`) != "-Xms256m -Xmx384m" {
		t.Fatal()
	}
	if UnquoteDotenvValue(`"-Xms256m -Xmx384m"`) != "-Xms256m -Xmx384m" {
		t.Fatal()
	}
}

func TestDotenvSingleQuoteBcryptShape(t *testing.T) {
	raw, err := FormatDotenvValue("$2a$12$abcdefghijklmnopqrstuv")
	if err != nil {
		t.Fatal(err)
	}
	if raw != "'$2a$12$abcdefghijklmnopqrstuv'" {
		t.Fatal(raw)
	}
	if UnquoteDotenvValue(raw) != "$2a$12$abcdefghijklmnopqrstuv" {
		t.Fatal()
	}
}
