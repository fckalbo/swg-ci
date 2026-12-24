package main

// W9-4 (CTO ruling Q1 = path (a), and W9-4 R2): amastan-priv runs keycloak-init once, with the staged
// request mounted read-only, to apply or to test the identity provider the console saved.
// keycloak-init runs as Keycloak's realm admin; the sidecar never holds an identity-provider role.
// The request file is the only input: no secret and no free text on the command line.
// Failing first on 1b04b56e: keycloakBrokerComposeArgv does not exist yet.

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

const brokerCompose = "docker compose -p amastan-community -f docker-compose.yml -f compose/layout/lite.yml --profile appliance --profile sso"

func TestKeycloakBrokerApplyArgv(t *testing.T) {
	req := "/run/amastan/keycloak-broker/req-3.json"
	argv, err := keycloakBrokerComposeArgv(brokerCompose, priv.VerbKeycloakBrokerApply, req)
	if err != nil {
		t.Fatal(err)
	}
	want := append(strings.Fields(brokerCompose),
		"run", "--rm", "--no-deps", "-T",
		"-v", req+":/run/broker-request.json:ro",
		"keycloak-init",
		"python3", "/scripts/keycloak_configure_ai_swg.py", "--apply-broker-request", "/run/broker-request.json",
	)
	if strings.Join(argv, " ") != strings.Join(want, " ") {
		t.Fatalf("argv:\n%q\nwant:\n%q", argv, want)
	}
}

func TestKeycloakBrokerTestArgv(t *testing.T) {
	req := "/run/amastan/keycloak-broker/test-3.json"
	argv, err := keycloakBrokerComposeArgv(brokerCompose, priv.VerbKeycloakBrokerTest, req)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(argv, " ")
	if !strings.HasSuffix(joined, "keycloak-init python3 /scripts/keycloak_configure_ai_swg.py --test-broker-request /run/broker-request.json") {
		t.Fatalf("test argv: %q", argv)
	}
	if !strings.Contains(joined, " -v "+req+":/run/broker-request.json:ro ") {
		t.Fatalf("request must be mounted read-only: %q", argv)
	}
}

func TestKeycloakBrokerArgvRefusals(t *testing.T) {
	req := "/run/amastan/keycloak-broker/req-3.json"
	cases := []struct{ name, compose, verb, req string }{
		{"sso profile off", "docker compose -p amastan-community -f docker-compose.yml --profile appliance", priv.VerbKeycloakBrokerApply, req},
		{"not docker compose", "bash -c id", priv.VerbKeycloakBrokerApply, req},
		{"empty compose", "", priv.VerbKeycloakBrokerApply, req},
		{"other verb", brokerCompose, priv.VerbStackRestart, req},
		{"path outside staging", brokerCompose, priv.VerbKeycloakBrokerApply, "/etc/shadow"},
		{"path walks out", brokerCompose, priv.VerbKeycloakBrokerTest, "/run/amastan/keycloak-broker/../x.json"},
		{"apply with a test file", brokerCompose, priv.VerbKeycloakBrokerApply, "/run/amastan/keycloak-broker/test-3.json"},
		{"test with an apply file", brokerCompose, priv.VerbKeycloakBrokerTest, req},
	}
	for _, c := range cases {
		if _, err := keycloakBrokerComposeArgv(c.compose, c.verb, c.req); err == nil {
			t.Fatalf("%s: must refuse", c.name)
		}
	}
}

func TestKeycloakBrokerVerbsAreDispatched(t *testing.T) {
	// An unknown live verb answers "live verb … not implemented"; the broker verbs must not.
	for _, verb := range []string{priv.VerbKeycloakBrokerApply, priv.VerbKeycloakBrokerTest} {
		err := runLiveVerb(verb, []string{"/run/amastan/keycloak-broker/req-0.json", "extra"})
		if err == nil || strings.Contains(err.Error(), "not implemented") {
			t.Fatalf("%s: %v", verb, err)
		}
	}
}
