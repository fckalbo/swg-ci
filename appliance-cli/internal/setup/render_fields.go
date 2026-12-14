package setup

import (
	"fmt"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	"github.com/mattn/go-runewidth"
)

const formHintRow = ui.MinRows - 3

func drawFormStep(g *ui.Grid, t ui.Theme, cat *ui.Catalog, step int, d Draft, vs ViewState, startRow int) int {
	fields := stepFormFields(step, d)
	labelW := formLabelWidth(step)
	row := startRow
	for i, f := range fields {
		if step == StepStorage && vs.StorageSub == 0 && i == 0 {
			row = drawDiskList(g, t, cat, d, vs, row, labelW)
			continue
		}
		val := fieldValue(step, i, d, vs, cat, t)
		dimVal := false
		if step == StepNameTime && i == 0 && strings.TrimSpace(d.Identity.Hostname) == "" {
			val = HostnamePlaceholderHint(d.Hardware)
			dimVal = true
		}
		focused := vs.Field == i
		if step == StepNameTime && i == 1 && strings.TrimSpace(d.Identity.AdminFQDN) == "" && !focused {
			val = adminNameHint(cat, d)
			dimVal = true
		}
		drawFieldRow(g, t, cat.T(f.labelKey), val, row, focused, dimVal, labelW)
		row++
	}
	if step == StepNameTime && vs.Field == 1 {
		g.PutString(row+1, contentX, clipLine(adminNameHint(cat, d), contentWidth), t.Dim, t.Background, false)
	}
	if step == StepAccounts {
		drawFieldRow(g, t, cat.T("field.accounts.console_user"), DefaultConsoleUser, row, false, true, labelW)
		row++
	}
	if step == StepNameTime && vs.Field == 2 && strings.TrimSpace(d.Identity.Timezone) != "" {
		matches := SearchTimezones(d.Identity.Timezone, 5)
		for j, z := range matches {
			sel := vs.TzPickIndex == j
			drawFieldRow(g, t, "  ", z, row, sel, false, labelW)
			row++
		}
	}
	if hint := stepFieldHintKey(step, cat); hint != "" && formHintRow > startRow+2 {
		g.PutString(formHintRow, contentX, clipLine(hint, contentWidth), t.Dim, t.Background, false)
	}
	return row
}

func formLabelWidth(step int) int {
	switch step {
	case StepAccounts, StepStorage:
		return 20
	default:
		return 16
	}
}

func stepFieldHintKey(step int, cat *ui.Catalog) string {
	switch step {
	case StepNetwork:
		return ""
	case StepStorage:
		return cat.T("field.hint.storage")
	default:
		if step >= StepNetwork && step <= StepTraffic {
			return cat.T("field.keys_hint")
		}
	}
	return ""
}

func drawFieldRow(g *ui.Grid, t ui.Theme, label, value string, row int, focused, dimValue bool, labelW int) {
	if row >= formHintRow {
		return
	}
	prefix := "  "
	if focused {
		prefix = t.FocusMarker() + " "
		fillRow(g, t, row, contentX, contentWidth, t.Selection)
	}
	labelPart := clipLine(label, labelW)
	gap := labelW - runewidth.StringWidth(labelPart)
	if gap < 1 {
		gap = 1
	}
	line := prefix + labelPart + repeatSpace(gap) + value
	if focused {
		line += t.FieldCursor()
	}
	fg := t.Text
	bold := focused
	if dimValue && !focused {
		fg = t.Dim
	}
	if focused {
		fg = t.White
	}
	g.PutString(row, contentX, clipLine(line, contentWidth), fg, t.Background, bold)
}

func drawDiskList(g *ui.Grid, t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState, row int, labelW int) int {
	if PackAllowsNoDataDisk(d.Pack) {
		focus := vs.StorageDiskSel == -1
		label := cat.T("field.storage.none_row")
		drawFieldRow(g, t, label, "", row, focus, false, labelW)
		row++
	}
	for i, disk := range vs.Disks {
		if row >= formHintRow-1 {
			break
		}
		focus := vs.StorageDiskSel == i
		val := fmt.Sprintf("%s  %d GiB  %s", disk.Path, disk.SizeGiB, clipLine(disk.Model, 20))
		drawFieldRow(g, t, "", val, row, focus, false, labelW)
		row++
	}
	if row < formHintRow {
		g.PutString(row, contentX, cat.T("field.storage.disk_nav"), t.Dim, t.Background, false)
		row++
	}
	return row
}

func repeatSpace(n int) string {
	if n <= 0 {
		return " "
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = ' '
	}
	return string(b)
}

// adminNameHint explains the optional Admin UI name: left empty, the Admin UI is
// reached at the management IP (the same fallback compose and the certificate use).
func adminNameHint(cat *ui.Catalog, d Draft) string {
	if d.Network.MgmtDHCP || strings.TrimSpace(d.Network.MgmtAddr) == "" {
		return cat.T("nametime.fqdn_optional_dhcp")
	}
	ip, err := stackenv.HostFromCIDR(d.Network.MgmtAddr)
	if err != nil {
		return cat.T("nametime.fqdn_optional_dhcp")
	}
	return fmt.Sprintf(cat.T("nametime.fqdn_optional"), ip)
}
