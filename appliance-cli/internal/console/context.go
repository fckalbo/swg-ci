package console

import (
	"fmt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/edition"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/status"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// DisplayContext holds status plus non-secret runtime labels for the console UI.
type DisplayContext struct {
	Report            status.Report
	Hostname          string
	AdminUIURL        string
	AdminName         string // SWG_ADMIN_FQDN; "" = the management IP is used
	MgmtIP            string
	PackSummary       string
	Seats             string // remote-browser seat limit ("" = unknown)
	Stale             bool
	StatusUnavailable bool // last refresh timed out (e.g. docker hang)
}

const contentMaxCol = ui.MinCols - 2 // last in-frame column index (col 78)

// adminUIURL builds the Admin UI address from runtime.env. The port follows the
// scheme exactly as compose publishes it (selftest.AdminUIPort: https → 8443 via
// compose/admin-ui-https.yml, http → 8080). Setup always writes
// ADMIN_UI_SCHEME=https (setup.applianceAdminUIScheme), so an absent value means https.
func adminUIURL(env map[string]string, report status.Report) string {
	scheme := strings.ToLower(firstNonEmpty(env["ADMIN_UI_SCHEME"], "https"))
	port, err := selftest.AdminUIPort(scheme)
	if err != nil {
		return ""
	}
	host := ""
	if env != nil {
		host = strings.TrimSpace(env["SWG_ADMIN_FQDN"])
	}
	if host == "" && report.ManagementIP.Status == status.FieldOK && report.ManagementIP.Value != nil {
		host = strings.TrimSpace(*report.ManagementIP.Value)
	}
	if host == "" {
		return ""
	}
	return scheme + "://" + net.JoinHostPort(host, port)
}

// seatsLine is the remote-browser (Goblin) seat limit. The licence cap is
// GOBLIN_LICENCE_MAX_SESSIONS in runtime.env (written by Setup apply); the
// memory-derived cap is GOBLIN_MAX_SESSIONS in the rendered Goblin settings
// (scripts/goblin/render-appliance-env.sh). The appliance uses the smaller one
// (stackenv.EffectiveGoblinSeatCap), and so does this line. How many seats are in
// use is only known to the Goblin control API (operator token), so it is not shown.
func seatsLine(cat *ui.Catalog, runtimeEnv, goblinEnv map[string]string) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	lic := positiveInt(runtimeEnv["GOBLIN_LICENCE_MAX_SESSIONS"])
	rendered := strings.TrimSpace(goblinEnv["GOBLIN_MAX_SESSIONS"])
	if rendered != "" {
		vars := stackenv.SecretVars{"GOBLIN_MAX_SESSIONS": rendered}
		if lic > 0 {
			vars["GOBLIN_LICENCE_MAX_SESSIONS"] = strconv.Itoa(lic)
		}
		n := stackenv.EffectiveGoblinSeatCap(vars)
		if n < 1 {
			return cat.T("console.seats.none")
		}
		return cat.Tf("console.seats.count", n)
	}
	if lic > 0 {
		return cat.Tf("console.seats.licence", lic)
	}
	return ""
}

func positiveInt(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 {
		return 0
	}
	return n
}

func packLine(env map[string]string, report status.Report) string {
	layout := "unavailable"
	if report.Layout.Status == status.FieldOK && report.Layout.Value != nil {
		layout = capitalizeWord(*report.Layout.Value)
	}
	pack := ""
	if env != nil {
		pack = strings.TrimSpace(env["SWG_PACK"])
	}
	if pack == "" {
		pack = layout
	}
	return pack + " · " + layout
}

// editionLabel is the customer-facing edition name.
func editionLabel(ed edition.Edition) string {
	switch ed {
	case edition.Community:
		return "Amastan Community"
	case edition.Lite:
		return "Amastan Lite"
	default:
		return string(ed)
	}
}

func healthSummary(cat *ui.Catalog, s status.Field[status.ServiceCounts]) (dot string, text string, fgKind int) {
	const (
		fgGreen = iota
		fgYellow
		fgRed
	)
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	if s.Status != status.FieldOK || s.Value == nil {
		return "○", cat.T("console.health.unavailable"), fgYellow
	}
	v := *s.Value
	switch {
	case v.Unhealthy > 0 || v.Stopped > 0:
		return "●", cat.Tf("console.health.bad", v.Unhealthy, v.Restarting, v.Stopped), fgRed
	case v.Restarting > 0:
		return "●", cat.Tf("console.health.restarting", v.Restarting), fgYellow
	case v.Total == 0:
		return "○", cat.T("console.health.none"), fgYellow
	default:
		return "●", cat.Tf("console.health.ok", v.Running), fgGreen
	}
}

func selfTestLine(cat *ui.Catalog, st status.Field[status.SelfTestSummary]) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	if st.Status != status.FieldOK || st.Value == nil {
		return cat.T("console.selftest.missing")
	}
	v := st.Value
	parts := []string{}
	for _, key := range []string{"pass", "warn", "fail", "skip"} {
		if n, ok := v.Summary[key]; ok && n > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", n, strings.ToUpper(key)))
		}
	}
	when := v.StartedAt.UTC().Format("2006-01-02 15:04")
	if len(parts) == 0 {
		return cat.Tf("console.selftest.empty", when)
	}
	return strings.Join(parts, " · ") + " · " + when
}

func managementIPLine(cat *ui.Catalog, mgmt status.Field[string]) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	ip := unavailableIP(mgmt)
	if net.ParseIP(ip) == nil {
		return cat.T("console.value.unavailable")
	}
	return ip
}

func dataIPLine(cat *ui.Catalog, data status.Field[string]) string {
	return managementIPLine(cat, data)
}

func resourcesLine(cat *ui.Catalog, r status.Resources) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	var parts []string
	if r.UptimeSeconds.Status == status.FieldOK && r.UptimeSeconds.Value != nil {
		parts = append(parts, formatUptime(cat, *r.UptimeSeconds.Value))
	}
	if r.CPUCount.Status == status.FieldOK && r.CPUCount.Value != nil &&
		r.Load1.Status == status.FieldOK && r.Load1.Value != nil && *r.CPUCount.Value > 0 {
		pct := (*r.Load1.Value / float64(*r.CPUCount.Value)) * 100
		if pct > 100 {
			pct = 100
		}
		parts = append(parts, cat.Tf("console.resources.cpu", pct))
	} else if r.CPUCount.Status == status.FieldOK && r.CPUCount.Value != nil {
		parts = append(parts, cat.Tf("console.resources.cpus", *r.CPUCount.Value))
	}
	if r.MemoryTotalBytes.Status == status.FieldOK && r.MemoryTotalBytes.Value != nil &&
		r.MemoryAvailableBytes.Status == status.FieldOK && r.MemoryAvailableBytes.Value != nil &&
		*r.MemoryTotalBytes.Value > 0 {
		used := float64(*r.MemoryTotalBytes.Value-*r.MemoryAvailableBytes.Value) / float64(*r.MemoryTotalBytes.Value) * 100
		parts = append(parts, cat.Tf("console.resources.ram", used))
	}
	if r.RootDiskUsedPercent.Status == status.FieldOK && r.RootDiskUsedPercent.Value != nil {
		parts = append(parts, cat.Tf("console.resources.disk", *r.RootDiskUsedPercent.Value))
	}
	if len(parts) == 0 {
		return cat.T("console.resources.unavailable")
	}
	return strings.Join(parts, " · ")
}

func formatUptime(cat *ui.Catalog, seconds float64) string {
	if seconds < 0 {
		return cat.T("console.uptime.unavailable")
	}
	d := time.Duration(seconds * float64(time.Second))
	days := int(d.Hours()) / 24
	hours := int(d.Hours()) % 24
	if days > 0 {
		return cat.Tf("console.uptime.days", days, hours)
	}
	if hours > 0 {
		return cat.Tf("console.uptime.hours", hours, int(d.Minutes())%60)
	}
	return cat.Tf("console.uptime.minutes", int(d.Minutes()))
}

func versionLine(cat *ui.Catalog, v status.Field[string]) string {
	if v.Status == status.FieldOK && v.Value != nil && *v.Value != "" {
		return *v.Value
	}
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	return cat.T("console.value.unavailable")
}

func unavailableIP(f status.Field[string]) string {
	if f.Status == status.FieldOK && f.Value != nil {
		return *f.Value
	}
	return ""
}

func capitalizeWord(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:]
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
