package setup

import (
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// normalizeCertsAdminUI maps legacy saved answers onto the current ca-issued label.
func normalizeCertsAdminUI(value string) string {
	v := strings.TrimSpace(strings.ToLower(value))
	if v == "self-signed" {
		return "ca-issued"
	}
	return strings.TrimSpace(value)
}

func certAdminUILabel(value string, cat *ui.Catalog) string {
	v := strings.TrimSpace(strings.ToLower(value))
	if v == "" {
		return cat.T("certs.choice.ca_issued")
	}
	switch v {
	case "ca-issued":
		return cat.T("certs.choice.ca_issued")
	case "import":
		return "import"
	default:
		return value
	}
}
