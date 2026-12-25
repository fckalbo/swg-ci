package main

// W9-4 ruling LITE (CTO): company sign-in is not available on the Lite pack. Lite is frozen, so its
// render carries no truststore and no shared host check for keycloak-init (lib-modules.sh appends
// compose/modules/keycloak-broker.yml on every layout but Lite). amastan-priv refuses both verbs
// first, before the egress, the model check or keycloak-init, when the stored SWG_COMPOSE_CMD is the
// Lite pack's (compose/packs/lite-pack.yml), with the one reason and a failed summary on stdout.

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const brokerLiteCompose = "docker compose -p amastan-community -f docker-compose.yml -f compose/layout/standard.yml " +
	"-f compose/layout/lite.yml -f compose/packs/lite-pack.yml --profile appliance --profile sso -f compose/packs/lite-ml-pin.yml"

func TestKeycloakBrokerIsRefusedOnLiteBeforeAnything(t *testing.T) {
	restoreEnvAfterRun(t)
	for _, c := range []struct{ verb, req string }{
		{priv.VerbKeycloakBrokerApply, brokerApplyReq},
		{priv.VerbKeycloakBrokerTest, brokerTestReq},
	} {
		t.Run(c.verb, func(t *testing.T) {
			rig := newBrokerEgressRig(t)
			if code := run([]string{"runtime-set", "SWG_COMPOSE_CMD=" + brokerLiteCompose}); code != 0 {
				t.Fatalf("runtime-set: %d", code)
			}
			rig.state(t, str(`{"state":"ready"}`)) // an open egress changes nothing: Lite is the reason
			err := liveKeycloakBroker(c.verb, c.req)
			if err == nil || !strings.Contains(err.Error(), "company sign-in is not available on Lite") {
				t.Fatalf("want the Lite refusal, got %v", err)
			}
			if len(rig.gates) != 0 || len(rig.runs) != 0 {
				t.Fatalf("Lite must refuse before anything runs: gates %v runs %v", rig.gates, rig.runs)
			}
			got := rig.summary(t)
			if got["state"] != "failed" || got["ok"] != false || got["detail"] != stackenv.KeycloakBrokerLiteDetail {
				t.Fatalf("summary %v", got)
			}
		})
	}
}

func TestTheLiteSentenceIsOneConstant(t *testing.T) {
	if stackenv.KeycloakBrokerLiteDetail != "company sign-in is not available on Lite" {
		t.Fatalf("%q", stackenv.KeycloakBrokerLiteDetail)
	}
}

func TestOnlyTheLitePackIsLite(t *testing.T) {
	for cmd, lite := range map[string]bool{
		brokerLiteCompose: true,
		brokerCompose:     false, // layout lite.yml alone is the Community pack's layout too
		strings.Replace(brokerLiteCompose, "lite-pack.yml", "community-pack.yml", 1):                                  false,
		"docker compose -p swg-project -f docker-compose.yml -f docker-compose.lab-appliance.yml --profile appliance": false,
		"docker compose -p x -f compose/packs/lite-pack.yml.bak --profile sso":                                        false,
		"": false,
	} {
		if got := stackenv.ComposeIsLite(cmd); got != lite {
			t.Errorf("ComposeIsLite(%q) = %v, want %v", cmd, got, lite)
		}
	}
}
