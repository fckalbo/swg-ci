package priv

// W9-4 (CTO ruling Q1 = path (a), and W9-4 R2): the identity-provider request the console saved is
// applied, and tested, by keycloak-init through two allowlisted verbs. Each takes exactly one
// staged request file under /run/amastan/keycloak-broker/ and nothing else (never the client
// secret on a command line). Host agent only: never on the SSH gate.
// Failing first on 1b04b56e: the verbs do not exist yet.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var brokerVerbs = []string{VerbKeycloakBrokerApply, VerbKeycloakBrokerTest}

func TestKeycloakBrokerVerbNames(t *testing.T) {
	if VerbKeycloakBrokerApply != "keycloak-broker-apply" || VerbKeycloakBrokerTest != "keycloak-broker-test" {
		t.Fatalf("verb names: %q %q", VerbKeycloakBrokerApply, VerbKeycloakBrokerTest)
	}
}

// Ruling R2d (review A P4): apply takes req-<n>.json only, test takes test-<n>.json only.
func TestKeycloakBrokerVerbsTakeOneStagedRequest(t *testing.T) {
	good := map[string][]string{
		VerbKeycloakBrokerApply: {"/run/amastan/keycloak-broker/req-3.json", "/run/amastan/keycloak-broker/req-123456789012.json"},
		VerbKeycloakBrokerTest:  {"/run/amastan/keycloak-broker/test-3.json", "/run/amastan/keycloak-broker/test-123456789012.json"},
	}
	for verb, paths := range good {
		for _, ok := range paths {
			if err := Parse(verb, []string{ok}); err != nil {
				t.Fatalf("%s %s: %v", verb, ok, err)
			}
		}
	}
}

func TestKeycloakBrokerVerbPathMatchesItsVerb(t *testing.T) {
	if Parse(VerbKeycloakBrokerApply, []string{"/run/amastan/keycloak-broker/test-3.json"}) == nil {
		t.Fatal("apply must refuse a test-*.json request")
	}
	if Parse(VerbKeycloakBrokerTest, []string{"/run/amastan/keycloak-broker/req-3.json"}) == nil {
		t.Fatal("test must refuse a req-*.json request (it may carry the client secret)")
	}
}

func TestKeycloakBrokerVerbsRefuseEverythingElse(t *testing.T) {
	bad := [][]string{
		nil,
		{},
		{"/run/amastan/keycloak-broker/req-3.json", "extra"},
		{"--client-secret=w94-not-a-real-client-secret-7Qx2"},
		{"/run/amastan/keycloak-broker/../shadow"},
		{"/run/amastan/keycloak-broker//req-3.json"},
		{"/run/amastan/other/req-3.json"},
		{"/run/amastan/keycloak-broker/req-3.yaml"},
		{"/run/amastan/keycloak-broker/req-abc.json"},
		{"/run/amastan/keycloak-broker/req-1234567890123.json"},
		{"/tmp/req-3.json"},
		{"/tmp/amastan-test/keycloak-broker/req-3.json"},
		{"/run/amastan/keycloak-broker/req-3.json;id"},
		{"run/amastan/keycloak-broker/req-3.json"},
	}
	for _, verb := range brokerVerbs {
		for _, args := range bad {
			if Parse(verb, args) == nil {
				t.Fatalf("%s must refuse %q", verb, args)
			}
		}
	}
}

func TestKeycloakBrokerVerbsAreListedButNeverOnTheSSHGate(t *testing.T) {
	listed := map[string]bool{}
	for _, v := range AllVerbNames() {
		listed[v] = true
	}
	gate, err := os.ReadFile(filepath.Clean(filepath.Join("..", "..", "..", "packaging", "host", "bin", "amastan-ssh-gate")))
	if err != nil {
		t.Fatal(err)
	}
	for _, verb := range brokerVerbs {
		if !listed[verb] {
			t.Fatalf("%s missing from AllVerbNames", verb)
		}
		if strings.Contains(string(gate), verb) {
			t.Fatalf("%s must never be reachable over SSH (host agent only)", verb)
		}
	}
}
