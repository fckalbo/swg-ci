package stackenv

import "strings"

// W9-4 ruling LITE: Lite is frozen, so company sign-in is not available on the Lite pack. Its
// compose objects live in KeycloakBrokerModule, which lib-modules.sh appends on every layout but the
// Lite pack; amastan-priv and the appliance agent refuse the broker up front on Lite.

// KeycloakBrokerLiteDetail is the one reason every layer gives on Lite.
const KeycloakBrokerLiteDetail = "company sign-in is not available on Lite"

// KeycloakBrokerModule holds the broker's Keycloak objects (truststore, shared host check).
const KeycloakBrokerModule = "compose/modules/keycloak-broker.yml"

// LitePackFile is the pack file only the Lite pack's argv carries (lib-community-compose.sh and
// deploy-appliance.sh --layout lite; the Community pack runs layout lite with community-pack.yml).
const LitePackFile = "compose/packs/lite-pack.yml"

// ComposeIsLite reports whether a stored SWG_COMPOSE_CMD is the Lite pack's (-f LitePackFile).
func ComposeIsLite(composeCmd string) bool {
	tokens := strings.Fields(composeCmd)
	for i := 0; i+1 < len(tokens); i++ {
		if tokens[i] == "-f" && tokens[i+1] == LitePackFile {
			return true
		}
	}
	return false
}
