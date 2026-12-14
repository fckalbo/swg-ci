package console

import (
	"fmt"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

func renderUnlockPrompt(t ui.Theme, cat *ui.Catalog, titleKey, hintKey, secret, flash string) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	g := ui.NewGrid(t)
	ui.DrawConsoleFrame(g, t, cat.T("frame.console_title"))
	putFramed(g, t, 6, 10, cat.T(titleKey), t.White, t.Background, true)
	putFramed(g, t, 9, 10, cat.T(hintKey), t.Muted, t.Background, false)
	mask := strings.Repeat("•", len(secret))
	if mask == "" {
		mask = "_"
	}
	putFramed(g, t, 12, 10, mask, t.Cyan, t.Background, false)
	drawHRule(g, t, footerDivider, "")
	putFramed(g, t, footerTextRow, 3, cat.T("console.unlock.submit"), t.Dim, t.Background, false)
	if flash != "" {
		putFramed(g, t, footerTextRow+1, 3, flash, t.Yellow, t.Background, false)
	}
	return g.Render(t)
}

func tryResultMessage(cat *ui.Catalog, res sessionlock.TryResult) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	switch res {
	case sessionlock.TryOK:
		return ""
	case sessionlock.TryWrong:
		return cat.T("console.unlock.wrong")
	case sessionlock.TryLockout:
		return cat.T("console.unlock.lockout")
	case sessionlock.TryUnavailable:
		return cat.T("console.unlock.unavailable")
	case sessionlock.TryError:
		return cat.T("console.unlock.error")
	default:
		return ""
	}
}

func formatLockoutFlash(cat *ui.Catalog, d time.Duration) string {
	if d <= 0 {
		return tryResultMessage(cat, sessionlock.TryLockout)
	}
	mins := int(d.Minutes())
	secs := int(d.Seconds()) % 60
	return fmt.Sprintf(cat.T("console.lockout"), mins, secs)
}
