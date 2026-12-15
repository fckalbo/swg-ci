package setup

import (
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// RuntimeMLDisabledValue is the SWG_ML_DISABLED value Setup writes via runtime-set.
// Decided from pack × AI block (AVX/SSE facts), never from compose file order:
//
//	unknown or empty pack → always "1" (fail-safe AI off)
//	Lite pack             → always "1" (no Triton; never cleared)
//	AI-capable + blocked  → "1"
//	AI-capable + AVX ok   → "" (explicit clear of a prior AI-off)
func RuntimeMLDisabledValue(pack PackID, aiBlocked bool) string {
	id := PackID(strings.TrimSpace(string(pack)))
	if id == "" {
		return "1"
	}
	if _, ok := PackByID(id); !ok {
		return "1"
	}
	if stackenv.DeployPackFromWizard(string(id)) == "lite" {
		return "1"
	}
	if aiBlocked {
		return "1"
	}
	return ""
}
