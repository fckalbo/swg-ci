package priv

import (
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// AppendPrivAudit appends one detail line to the priv audit log (in addition to per-verb summary).
func AppendPrivAudit(detail string) {
	path := diskencrypt.ResolvePrivAuditPath()
	_ = os.MkdirAll(filepath.Dir(path), 0o750)
	line := fmt.Sprintf("%s %s\n", time.Now().UTC().Format(time.RFC3339), detail)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}
