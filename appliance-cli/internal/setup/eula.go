package setup

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// EULALines returns summary lines for display (full text path in i18n).
func EULALines(cat *ui.Catalog) []string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	raw := cat.T("agreement.eula_body")
	if raw == "" {
		return nil
	}
	return strings.Split(raw, "\n")
}

// EULASha256 fingerprints the displayed EULA text for answers.eula.sha256 (no secrets).
func EULASha256(cat *ui.Catalog) string {
	h := sha256.Sum256([]byte(strings.Join(EULALines(cat), "\n")))
	return hex.EncodeToString(h[:])
}

// EULAScrollMetrics reports how many lines fit in the viewport and total lines.
func EULAScrollMetrics(cat *ui.Catalog) (viewport, total int) {
	lines := EULALines(cat)
	total = len(lines)
	const viewRows = 9
	if total < viewRows {
		return total, total
	}
	return viewRows, total
}

// EULAVisibleLines returns a window of lines for rendering.
func EULAVisibleLines(cat *ui.Catalog, scrollTop int) []string {
	lines := EULALines(cat)
	vp, _ := EULAScrollMetrics(cat)
	if scrollTop < 0 {
		scrollTop = 0
	}
	if scrollTop > len(lines)-vp {
		scrollTop = len(lines) - vp
	}
	if scrollTop < 0 {
		scrollTop = 0
	}
	end := scrollTop + vp
	if end > len(lines) {
		end = len(lines)
	}
	return lines[scrollTop:end]
}

// EULAAtEnd reports whether scrollTop shows the last lines.
func EULAAtEnd(cat *ui.Catalog, scrollTop int) bool {
	_, total := EULAScrollMetrics(cat)
	vp, _ := EULAScrollMetrics(cat)
	return scrollTop+vp >= total
}

// FormatEULAFootnote returns the on-disk path hint.
func FormatEULAFootnote(cat *ui.Catalog, lang ui.Lang) string {
	if cat == nil {
		cat = ui.DefaultCatalog()
	}
	return fmt.Sprintf(cat.T("agreement.full_path"), lang)
}
