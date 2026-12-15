package setup

import (
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// FreshDraft builds an empty wizard draft from detected hardware (live path — no fixture values).
func FreshDraft(hw Hardware, lang ui.Lang) Draft {
	mgmtNIC, dataNIC := suggestNICRoles(hw)
	return Draft{
		Hardware:  hw,
		Lang:      lang,
		Preflight: RunPreflight(),
		Network: NetworkDraft{
			Mode:        defaultNetworkMode(hw),
			MgmtNIC:     mgmtNIC,
			DataNIC:     dataNIC,
			InternetVia: "direct",
		},
		Identity: IdentityDraft{
			Timezone: "UTC",
			NTP:      []string{"pool.ntp.org"},
		},
		Accounts: AccountsDraft{
			ConsoleUser: DefaultConsoleUser,
		},
		Certs: CertsDraft{Inspection: "generate", AdminUI: "ca-issued"},
		Storage: StorageDraft{
			RetentionDays: 90,
			BackupType:    "local",
			BackupPath:    "/var/lib/amastan/backup",
			Schedule:      "0 2 * * *",
			Keep:          14,
		},
		Directory: DirectoryDraft{Skipped: true},
		Alerts:    AlertsDraft{Skipped: true},
		Traffic: TrafficDraft{
			Agent:         true,
			ExplicitProxy: true,
			Inspection:    true,
			NeverInspect:  []string{"banking", "health", "government"},
			StartPolicy:   "recommended",
			SSHMgmtOnly:   true,
			Updates:       "offline",
		},
	}
}

// defaultNetworkMode suggests Isolated (management and data on separate cards)
// when the box has two network cards, Linked otherwise.
func defaultNetworkMode(hw Hardware) string {
	if hw.NICCount >= 2 || len(hw.NICs) >= 2 {
		return "isolated"
	}
	return "linked"
}

// unusedNICs lists the cards a Linked network leaves unconfigured (all but the
// management card: plan.network puts both addresses on that one).
func unusedNICs(d Draft) []string {
	if strings.ToLower(strings.TrimSpace(d.Network.Mode)) != "linked" {
		return nil
	}
	var out []string
	for _, n := range d.Hardware.NICs {
		if n != d.Network.MgmtNIC {
			out = append(out, n)
		}
	}
	return out
}

func suggestNICRoles(hw Hardware) (mgmt, data string) {
	nics := hw.NICs
	if len(nics) == 0 {
		return "", ""
	}
	if len(nics) == 1 {
		return nics[0], nics[0]
	}
	return nics[0], nics[1]
}

// BestPackIndex returns the largest installable pack that fits, or Community Lite when none fit.
func BestPackIndex(hw Hardware) int {
	packs := Packs()
	liteIdx := 0
	for i, p := range packs {
		if p.ID == PackCommunityLite {
			liteIdx = i
		}
	}
	// Suggest the largest free (Community) pack that fits: this image carries no
	// licence, and suggesting a paid pack sent rc12 straight to the licence screen.
	best := -1
	for i, p := range packs {
		if p.SizedWithUs || !p.Community {
			continue
		}
		if AssessFit(hw, p) != FitFail {
			best = i
		}
	}
	if best < 0 {
		return liteIdx
	}
	return best
}

// HostnamePlaceholderHint suggests a hostname from hardware (placeholder only, not pre-filled).
func HostnamePlaceholderHint(hw Hardware) string {
	if len(hw.NICs) == 0 {
		return "swg"
	}
	n := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return -1
	}, strings.ToLower(hw.NICs[0]))
	if n == "" {
		return "swg"
	}
	if len(n) > 8 {
		n = n[:8]
	}
	return "swg-" + n
}

// WelcomeLayoutSuffix derives people/layout text from the largest pack that fits.
func WelcomeLayoutSuffix(cat *ui.Catalog, hw Hardware) string {
	if BelowLiteRAMMinimum(hw) {
		return ""
	}
	idx := BestPackIndex(hw)
	packs := Packs()
	if idx < 0 || idx >= len(packs) {
		return ""
	}
	p := packs[idx]
	if AssessFit(hw, p) == FitFail {
		p, _ = PackByID(PackCommunityLite)
	}
	layout := SuggestLayout(hw, p.ID)
	layoutName := cat.T("layout." + string(layout))
	seats := p.SeatsLabel
	return cat.Tf("welcome.suggested_suffix", layoutName, seats)
}

// CollectApplyIssues returns all error-level validation issues for the full draft (review / apply gate).
func CollectApplyIssues(d Draft) []StepIssue {
	var out []StepIssue
	for step := StepLanguage; step <= StepTraffic; step++ {
		for _, iss := range ValidateStep(step, d) {
			if iss.Level == "error" {
				iss.Field = stepLabel(step) + "." + iss.Field
				out = append(out, iss)
			}
		}
	}
	return out
}

func stepLabel(step int) string {
	switch step {
	case StepNetwork:
		return "network"
	case StepNameTime:
		return "name_time"
	case StepAccounts:
		return "accounts"
	case StepCertificates:
		return "certificates"
	case StepStorage:
		return "storage"
	case StepDirectory:
		return "directory"
	case StepAlerts:
		return "alerts"
	case StepTraffic:
		return "traffic"
	default:
		return "step"
	}
}

// DraftReadyForApply is true when every step passes and both passwords are set.
func DraftReadyForApply(d Draft) bool {
	if d.Accounts.AdminPassword == "" || d.Accounts.ConsolePassword == "" {
		return false
	}
	for step := StepLanguage; step <= StepTraffic; step++ {
		if !CanAdvance(step, d) {
			return false
		}
	}
	return true
}
