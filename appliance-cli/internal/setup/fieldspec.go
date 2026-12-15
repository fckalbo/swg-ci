package setup

import (
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// FieldKind drives keyboard handling for one wizard row.
type FieldKind int

const (
	FieldText FieldKind = iota
	FieldChoice
	FieldPassword
	FieldDiskList
)

// formField describes one focusable row on a form step.
type formField struct {
	labelKey string
	kind     FieldKind
}

func networkFields(d Draft) []formField {
	fields := []formField{
		{"field.network.mode", FieldChoice},
		{"field.network.mgmt_nic", FieldChoice},
		{"field.network.mgmt_addr", FieldText},
		{"field.network.data_nic", FieldChoice},
		{"field.network.data_addr", FieldText},
		{"field.network.gateway", FieldText},
		{"field.network.dns", FieldText},
		{"field.network.internet", FieldChoice},
	}
	if strings.EqualFold(strings.TrimSpace(d.Network.InternetVia), "proxy") {
		fields = append(fields, formField{"field.network.proxy", FieldText})
	}
	return fields
}

func nameTimeFields() []formField {
	return []formField{
		{"field.nametime.hostname", FieldText},
		{"field.nametime.fqdn", FieldText},
		{"field.nametime.tz", FieldText},
		{"field.nametime.ntp", FieldText},
	}
}

func accountsFields() []formField {
	return []formField{
		{"field.accounts.admin", FieldText},
		{"field.accounts.email", FieldText},
		{"field.accounts.pw_admin", FieldPassword},
		{"field.accounts.pw_admin2", FieldPassword},
		{"field.accounts.pw_console", FieldPassword},
		{"field.accounts.pw_console2", FieldPassword},
	}
}

func certFields() []formField {
	return []formField{
		{"field.certs.inspection", FieldChoice},
		{"field.certs.admin_ui", FieldChoice},
	}
}

func storageFields() []formField {
	return []formField{
		{"field.storage.disk", FieldDiskList},
		{"field.storage.retention_cap", FieldChoice}, // keep within X% of the disk
	}
}

func stepFormFields(step int, d Draft) []formField {
	switch step {
	case StepNetwork:
		return networkFields(d)
	case StepNameTime:
		return nameTimeFields()
	case StepAccounts:
		return accountsFields()
	case StepCertificates:
		return certFields()
	case StepStorage:
		return storageFields()
	default:
		return nil
	}
}

func fieldCountForStep(step int, d Draft) int {
	return len(stepFormFields(step, d))
}

// fieldValue returns the display string for a field (secrets masked).
func fieldValue(step, idx int, d Draft, vs ViewState, cat *ui.Catalog, theme ui.Theme) string {
	_ = cat
	switch step {
	case StepNetwork:
		n := d.Network
		switch idx {
		case 0:
			return emptyHint(n.Mode, "linked")
		case 1:
			return emptyHint(n.MgmtNIC, "(pick)")
		case 2:
			return n.MgmtAddr
		case 3:
			return emptyHint(n.DataNIC, "(pick)")
		case 4:
			return n.DataAddr
		case 5:
			return n.Gateway
		case 6:
			if len(n.DNS) > 0 {
				return n.DNS[0]
			}
			return ""
		case 7:
			return emptyHint(n.InternetVia, "direct")
		case 8:
			return n.ProxyURL
		}
	case StepNameTime:
		id := d.Identity
		switch idx {
		case 0:
			return id.Hostname
		case 1:
			return id.AdminFQDN
		case 2:
			return id.Timezone
		case 3:
			if len(id.NTP) > 0 {
				return id.NTP[0]
			}
			return ""
		}
	case StepAccounts:
		a := d.Accounts
		switch idx {
		case 0:
			return a.AdminUser
		case 1:
			return a.AlertEmail
		case 2:
			return maskField(a.AdminPassword, theme)
		case 3:
			return maskField(vs.AdminPw2, theme)
		case 4:
			return maskField(a.ConsolePassword, theme)
		case 5:
			return maskField(vs.ConsolePw2, theme)
		}
	case StepCertificates:
		c := d.Certs
		switch idx {
		case 0:
			return emptyHint(c.Inspection, "generate")
		case 1:
			return certAdminUILabel(c.AdminUI, cat)
		}
	case StepStorage:
		switch idx {
		case 0:
			if d.Storage.DataDisk == "none" {
				return cat.T("field.storage.none_value")
			}
			return d.Storage.DataDisk
		case 1:
			if d.Storage.RetentionCapPercent == 0 {
				return cat.T("storage.retention_cap_off")
			}
			return cat.Tf("storage.retention_cap", d.Storage.RetentionCapPercent)
		}
	}
	return ""
}

func emptyHint(v, hint string) string {
	if strings.TrimSpace(v) == "" {
		return hint
	}
	return v
}

func maskField(pw string, theme ui.Theme) string {
	return bulletsForTheme(pw, theme)
}

// PackAllowsNoDataDisk reports whether community packs may use data_disk: none.
func PackAllowsNoDataDisk(id PackID) bool {
	p, ok := PackByID(id)
	return ok && p.Community
}
