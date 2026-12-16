package setup

import (
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

func renderNetwork(t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepNetwork, d)
	putTitle(g, t, cat, 2, "network.title", "network.subtitle")
	drawFormStep(g, t, cat, StepNetwork, d, vs, 5)
	probeRow := 16
	if unused := unusedNICs(d); len(unused) > 0 {
		g.PutString(probeRow-1, contentX, clipLine(cat.Tf("network.linked_unused", strings.Join(unused, ", "), d.Network.MgmtNIC), contentWidth), t.Yellow, t.Background, false)
	}
	if vs.ProbeBusy {
		g.PutString(probeRow, contentX, cat.T("network.probe_busy"), t.Yellow, t.Background, false)
	} else if !d.Probe.Ran {
		g.PutString(probeRow, contentX, cat.T("network.probe_idle"), t.Dim, t.Background, false)
	} else {
		upd := cat.T("network.probe_updates_offline")
		if !d.Probe.UpdatesOffline {
			upd = t.OkFail(d.Probe.UpdateOK)
		}
		line := cat.Tf("network.probe_line_short",
			t.OkFail(d.Probe.PingOK), t.OkFail(d.Probe.DNSOK), upd)
		fg := t.Green
		if !d.Probe.PingOK || !d.Probe.DNSOK || (!d.Probe.UpdatesOffline && !d.Probe.UpdateOK) {
			fg = t.Yellow
		}
		g.PutString(probeRow, contentX, clipLine(line, contentWidth), fg, t.Background, false)
		if d.Probe.Detail != "" {
			g.PutString(probeRow+1, contentX, clipLine(d.Probe.Detail, contentWidth), t.Muted, t.Background, false)
		}
	}
	g.PutString(ui.MinRows-3, contentX, clipLine(cat.T("network.probe_ack_hint"), contentWidth), t.Dim, t.Background, false)
	// Rows probeRow+2..formHintRow-1 are free; row formHintRow holds the key hint.
	putIssues(g, t, probeRow+2, StepIssuesForView(StepNetwork, d, vs))
	return g.Render(t)
}

func renderNameTime(t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepNameTime, d)
	putTitle(g, t, cat, 2, "nametime.title", "nametime.subtitle")
	drawFormStep(g, t, cat, StepNameTime, d, vs, 5)
	putIssues(g, t, 17, StepIssuesForView(StepNameTime, d, vs))
	return g.Render(t)
}

func renderAccounts(t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepAccounts, d)
	putTitle(g, t, cat, 2, "accounts.title", "accounts.subtitle")
	drawFormStep(g, t, cat, StepAccounts, d, vs, 5)
	putIssues(g, t, 15, StepIssuesForView(StepAccounts, d, vs))
	return g.Render(t)
}

func renderCertificates(t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepCertificates, d)
	putTitle(g, t, cat, 2, "certs.title", "certs.subtitle")
	drawFormStep(g, t, cat, StepCertificates, d, vs, 5)
	putIssues(g, t, 12, StepIssuesForView(StepCertificates, d, vs))
	return g.Render(t)
}

func renderStorage(t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepStorage, d)
	switch vs.StorageSub {
	case 1:
		putTitle(g, t, cat, 2, "storage.enc_title", "storage.enc_recovery_hint")
		g.PutString(5, contentX, vs.RecoveryCode, t.Yellow, t.Background, false)
		g.PutString(7, contentX, cat.T("storage.enc_confirm_enter"), t.Muted, t.Background, false)
		return g.Render(t)
	case 2:
		putTitle(g, t, cat, 2, "storage.enc_confirm_title", "storage.enc_confirm_sub")
		g.PutString(5, contentX, vs.RecoveryConfirm, t.Text, t.Background, false)
		putWrappedError(g, t, 7, vs.StorageError)
		return g.Render(t)
	case 4:
		putTitle(g, t, cat, 2, "storage.enc_recovery_retype_title", "storage.enc_recovery_retype_sub")
		g.PutString(5, contentX, vs.RecoveryRetype, t.Text, t.Background, false)
		putWrappedError(g, t, 7, vs.StorageError)
		return g.Render(t)
	case 3:
		putTitle(g, t, cat, 2, "storage.enc_manual_pass_title", "storage.enc_manual_pass_sub")
		mask := "*"
		if t.GlyphUTF8 {
			mask = "•"
		}
		g.PutString(5, contentX, strings.Repeat(mask, len(vs.ManualPass)), t.Text, t.Background, false)
		g.PutString(6, contentX, strings.Repeat(mask, len(vs.ManualPass2)), t.Text, t.Background, false)
		putWrappedError(g, t, 8, vs.StorageError)
		return g.Render(t)
	default:
		putTitle(g, t, cat, 2, "storage.title", "storage.subtitle")
	}
	drawFormStep(g, t, cat, StepStorage, d, vs, 5)
	row := 12
	if vs.StorageBusy {
		plan := EncryptPlan(d.Hardware.DiskGiB)
		g.PutString(row, contentX, clipLine(cat.Tf("storage.enc_plan", plan.DiskGiB, plan.EstimateMinutes), contentWidth), t.Muted, t.Background, false)
		row++
		g.PutString(row, contentX, clipLine(cat.T("storage.enc_busy"), contentWidth), t.Yellow, t.Background, false)
		row++
	}
	if vs.StorageError != "" {
		for i, line := range wrapBlurb(vs.StorageError, contentWidth) {
			if i > 1 {
				break
			}
			g.PutString(row+i, contentX, line, t.Red, t.Background, false)
		}
		row += 2
	}
	if row < 13 {
		row = 13
	}
	g.PutString(row, contentX, clipLine(cat.T("storage.retention_by_age"), contentWidth), t.Muted, t.Background, false)
	row++
	if vs.DiskEncDone || d.Storage.DiskEncAck {
		g.PutString(row, contentX, cat.T("storage.enc_done"), t.Green, t.Background, false)
	} else if !vs.StorageBusy {
		g.PutString(row, contentX, clipLine(cat.T("storage.enc_start_hint"), contentWidth), t.Muted, t.Background, false)
	}
	putIssues(g, t, row+2, StepIssuesForView(StepStorage, d, vs))
	return g.Render(t)
}

func renderDirectory(t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepDirectory, d)
	putTitle(g, t, cat, 2, "directory.title", "directory.subtitle")
	if d.Directory.Skipped {
		g.PutString(6, contentX, clipLine(cat.T("directory.skipped"), contentWidth), t.Yellow, t.Background, false)
	} else {
		// FullApply only derives SSO on/off from Directory answers — do not display URL/BaseDN
		// as if they were applied as a directory connection.
		g.PutString(6, contentX, clipLine(cat.T("directory.sso_from_choice"), contentWidth), t.Text, t.Background, false)
	}
	g.PutString(10, contentX, cat.T("directory.skip_hint"), t.Dim, t.Background, false)
	putIssues(g, t, 12, ValidateStep(StepDirectory, d))
	return g.Render(t)
}

func renderAlerts(t ui.Theme, cat *ui.Catalog, d Draft, _ ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepAlerts, d)
	putTitle(g, t, cat, 2, "alerts.title", "alerts.subtitle")
	if d.Alerts.Skipped {
		g.PutString(6, contentX, clipLine(cat.T("alerts.skipped"), contentWidth), t.Yellow, t.Background, false)
	} else {
		// SMTP host and SIEM target are not applied by FullApply — do not display them as collected config.
		g.PutString(6, contentX, clipLine(cat.T("alerts.not_applied"), contentWidth), t.Muted, t.Background, false)
	}
	g.PutString(10, contentX, cat.T("alerts.skip_hint"), t.Dim, t.Background, false)
	putIssues(g, t, 12, ValidateStep(StepAlerts, d))
	return g.Render(t)
}

func renderTraffic(t ui.Theme, cat *ui.Catalog, d Draft, _ ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepTraffic, d)
	putTitle(g, t, cat, 2, "traffic.title", "traffic.subtitle")
	tr := d.Traffic
	g.PutString(5, contentX, clipLine(cat.Tf("traffic.path", yn(cat, tr.Agent), yn(cat, tr.ExplicitProxy)), contentWidth), t.Text, t.Background, false)
	g.PutString(6, contentX, clipLine(cat.Tf("traffic.inspect", yn(cat, tr.Inspection), strings.Join(tr.NeverInspect, ", ")), contentWidth), t.Muted, t.Background, false)
	mode := tr.FailMode
	if mode == "" {
		mode = cat.T("traffic.fail_choose")
	}
	g.PutString(7, contentX, clipLine(cat.Tf("traffic.fail", mode), contentWidth), t.Muted, t.Background, false)
	if tr.FailMode == "open" {
		g.PutString(8, contentX, clipLine(cat.T("traffic.fail_open_warn"), contentWidth), t.Yellow, t.Background, false)
	}
	g.PutString(9, contentX, clipLine(cat.Tf("traffic.policy", tr.StartPolicy), contentWidth), t.Muted, t.Background, false)
	g.PutString(10, contentX, clipLine(cat.Tf("traffic.ssh", yn(cat, tr.SSHMgmtOnly), yn(cat, tr.RemoteSupport), tr.Updates), contentWidth), t.Muted, t.Background, false)
	g.PutString(11, contentX, clipLine(cat.T("traffic.advance_hint"), contentWidth), t.Dim, t.Background, false)
	putIssues(g, t, 13, ValidateStep(StepTraffic, d))
	return g.Render(t)
}

func renderReview(t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepReview, d)
	putTitle(g, t, cat, 2, "review.title", "review.subtitle")
	g.PutString(5, contentX, clipLine(cat.T("review.confirm_hint"), contentWidth), t.Text, t.Background, false)
	row := 7
	if vs.ApplyError != "" {
		// Wrap the whole error (Apply errors carry the failing step and its cause).
		putWrappedError(g, t, row, vs.ApplyError)
		row += len(wrapBlurb(vs.ApplyError, contentWidth))
	}
	if vs.ApplyBusy {
		if row < 8 {
			row = 8
		}
		g.PutString(row, contentX, cat.T("review.applying"), t.Yellow, t.Background, false)
		row++
	}
	issueRow := row + 1
	if issueRow < 10 {
		issueRow = 10
	}
	putIssues(g, t, issueRow, collectReviewIssues(d))
	return g.Render(t)
}

func renderDone(t ui.Theme, cat *ui.Catalog, d Draft, vs ViewState) string {
	g := ui.NewGrid(t)
	drawChrome(g, t, cat, StepDone, d)
	putTitle(g, t, cat, 2, "done.title", "done.subtitle")
	g.PutString(6, contentX, clipLine(vs.StackSummary, contentWidth), t.Text, t.Background, false)
	nextRow := formHintRow - 1
	switch {
	case vs.SelfTestRunning:
		g.PutString(8, contentX, clipLine(cat.T("done.selftest_running"), contentWidth), t.Yellow, t.Background, false)
	case vs.SelfTestReport != nil:
		rep := *vs.SelfTestReport
		fg := t.Green
		switch {
		case rep.Summary[selftest.Fail] > 0:
			fg = t.Red
		case rep.Summary[selftest.Warn] > 0:
			fg = t.Yellow
		}
		g.PutString(8, contentX, clipLine(cat.T("done.selftest_label")+" "+selftest.SummaryLine(rep.Summary), contentWidth), fg, t.Background, true)
		row := 9
		if vs.SelfTestErr != "" && row < nextRow {
			g.PutString(row, contentX, clipLine(cat.T("done.selftest_not_saved")+" "+vs.SelfTestErr, contentWidth), t.Yellow, t.Background, false)
			row++
		}
		// Failures first, then warnings: what the operator has to look at.
		for _, want := range []string{selftest.Fail, selftest.Warn} {
			for _, c := range rep.Checks {
				if c.Status != want || row >= nextRow-1 {
					continue
				}
				line := strings.ToUpper(c.Status) + " " + c.ID + " " + c.Title
				if c.Detail != "" {
					line += " — " + c.Detail
				}
				cfg := t.Yellow
				if c.Status == selftest.Fail {
					cfg = t.Red
				}
				g.PutString(row, contentX, clipLine(line, contentWidth), cfg, t.Background, false)
				row++
			}
		}
	}
	g.PutString(nextRow, contentX, clipLine(cat.T("done.next"), contentWidth), t.Muted, t.Background, false)
	return g.Render(t)
}

// putWrappedError draws an error over as many lines as it needs, inside the
// content column and above the key-hint row, so the reason is never cut off
// or drawn past the frame.
func putWrappedError(g *ui.Grid, t ui.Theme, row int, msg string) {
	for i, line := range wrapBlurb(msg, contentWidth) {
		if row+i >= formHintRow {
			break
		}
		g.PutString(row+i, contentX, clipLine(line, contentWidth), t.Red, t.Background, false)
	}
}

func putIssues(g *ui.Grid, t ui.Theme, row int, issues []StepIssue) {
	for i, issue := range issues {
		if row+i >= formHintRow { // never overwrite the key-hint row
			break
		}
		fg := t.Yellow
		if issue.Level == "error" {
			fg = t.Red
		}
		g.PutString(row+i, contentX, clipLine(issue.Message, contentWidth), fg, t.Background, false)
	}
}

func bulletsForTheme(pw string, t ui.Theme) string {
	if pw == "" {
		if t.GlyphUTF8 {
			return "········"
		}
		return "********"
	}
	n := len(pw)
	if n > 12 {
		n = 12
	}
	ch := "*"
	if t.GlyphUTF8 {
		ch = "•"
	}
	return strings.Repeat(ch, n)
}

func strengthLabel(cat *ui.Catalog, pw string) string {
	switch PasswordStrength(pw) {
	case 3:
		return cat.T("accounts.strength.strong")
	case 2:
		return cat.T("accounts.strength.ok")
	case 1:
		return cat.T("accounts.strength.weak")
	default:
		return cat.T("accounts.strength.empty")
	}
}

func yn(cat *ui.Catalog, v bool) string {
	if v {
		return cat.T("yn.yes")
	}
	return cat.T("yn.no")
}
