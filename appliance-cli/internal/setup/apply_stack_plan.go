package setup

import (
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// ApplyStackPlan is the module/service set Setup apply will start (before compose argv).
type ApplyStackPlan struct {
	ModulesCSV string
	Services   []string
	AIBlocked  bool
	AIReason   string
}

// PlanApplyStack chooses modules for this box. Without AVX/SSE4.2 it never includes
// Triton or other AI services that need those CPU flags. Empty ModulesCSV means
// "use the pack defaults" (only when AI is allowed).
func PlanApplyStack(d Draft, operatorModules string) ApplyStackPlan {
	op := strings.TrimSpace(operatorModules)
	if OfferAIParts(d) {
		p := ApplyStackPlan{ModulesCSV: op}
		if packIncludesAIEdge(d.Pack, op) {
			p.Services = append(p.Services, "triton")
		}
		return p
	}
	mods := op
	if mods == "" {
		mods = defaultModulesWithoutAI(d.Pack)
	} else {
		mods = stripAIModulesCSV(mods)
	}
	return ApplyStackPlan{
		ModulesCSV: mods,
		Services:   nil, // never Triton / AI services
		AIBlocked:  true,
		AIReason:   AIPartsBlockMessage(d),
	}
}

func packIncludesAIEdge(pack PackID, operatorModules string) bool {
	if op := strings.TrimSpace(operatorModules); op != "" {
		for _, p := range strings.Split(op, ",") {
			if strings.TrimSpace(p) == "ai-edge" {
				return true
			}
		}
		return false
	}
	// Pack defaults: Community (not Lite) enables ai-edge → Triton.
	return stackenv.DeployPackFromWizard(string(pack)) == "community"
}

func defaultModulesWithoutAI(pack PackID) string {
	switch stackenv.DeployPackFromWizard(string(pack)) {
	case "lite":
		return "core,rbi"
	default:
		// Community pack_defaults with ai-edge / ai-heavy / ai_guard forced off.
		return "core,rbi,filescan,dlp,casb,mail,onestory"
	}
}

func stripAIModulesCSV(csv string) string {
	var out []string
	for _, p := range strings.Split(csv, ",") {
		p = strings.TrimSpace(p)
		if p == "" || isAIModuleID(p) {
			continue
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return "core"
	}
	return strings.Join(out, ",")
}

func isAIModuleID(id string) bool {
	switch strings.TrimSpace(id) {
	case "ai-edge", "ai-heavy", "ai_guard", "ai":
		return true
	default:
		return false
	}
}
