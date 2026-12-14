package breakglass

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AuditAppend writes one append-only audit line.
func AuditAppend(event string) error {
	path := ResolveAuditLogPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	line := fmt.Sprintf("%s event=%s\n", time.Now().UTC().Format(time.RFC3339Nano), event)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

// AuditRefused logs install-refused:<reason>.
func AuditRefused(reason RefusalReason) {
	_ = AuditAppend("install-refused:" + string(reason))
}

// ReadRecentAuditLines returns up to n trailing non-empty lines from the audit log.
func ReadRecentAuditLines(n int) ([]string, error) {
	path := ResolveAuditLogPath()
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var lines []string
	for _, ln := range strings.Split(string(raw), "\n") {
		ln = strings.TrimSpace(ln)
		if ln != "" {
			lines = append(lines, ln)
		}
	}
	if n <= 0 || len(lines) <= n {
		return lines, nil
	}
	return lines[len(lines)-n:], nil
}
