package stackenv

import (
	"path/filepath"
	"strings"
)

// DeployPack is deploy-appliance.sh --pack (lite|community) for layout=lite.
func DeployPackFromWizard(wizardPack string) string {
	switch strings.TrimSpace(wizardPack) {
	case "community-lite", "sku-25":
		return "lite"
	case "community-standard", "community", "community-25":
		return "community"
	default:
		return "community"
	}
}

// SKUEnvRel returns config/sku/*.env relative to install root for a wizard pack id.
func SKUEnvRel(wizardPack string) string {
	switch strings.TrimSpace(wizardPack) {
	case "community-lite", "sku-25":
		return filepath.Join("config", "sku", "community-lite.env")
	case "community-standard", "community", "community-25":
		return filepath.Join("config", "sku", "community.env")
	default:
		return filepath.Join("config", "sku", "community.env")
	}
}
