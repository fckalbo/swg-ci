package tasks

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

const DefaultHostDir = "/var/lib/amastan/tasks"

var taskIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// ValidateTaskID rejects empty, path-like, or otherwise unsafe task ids.
func ValidateTaskID(id string) error {
	if id == "" {
		return fmt.Errorf("task id required")
	}
	if strings.Contains(id, "..") || strings.ContainsAny(id, `/\`) {
		return fmt.Errorf("invalid task id")
	}
	if !taskIDPattern.MatchString(id) {
		return fmt.Errorf("invalid task id")
	}
	return nil
}

// WriteHostRecord writes the task JSON atomically with mode 0640.
// Free-text fields are redacted before the file is written. A one-line task
// summary is appended to priv.log (AMASTAN_PRIV_AUDIT / default path).
// Ownership is left to the caller process (root when run via amastan-priv).
func WriteHostRecord(dir string, rec Record) (string, error) {
	if dir == "" {
		dir = DefaultHostDir
	}
	if err := ValidateTaskID(rec.ID); err != nil {
		return "", err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return "", err
	}
	if rec.Source == "" {
		rec.Source = "host"
	}
	RedactRecord(&rec)
	final := filepath.Join(dir, rec.ID+".json")
	cleanDir, err := filepath.Abs(dir)
	if err != nil {
		return "", err
	}
	cleanFinal, err := filepath.Abs(final)
	if err != nil {
		return "", err
	}
	sep := string(os.PathSeparator)
	if cleanFinal != cleanDir+sep+filepath.Base(cleanFinal) || !strings.HasPrefix(cleanFinal, cleanDir+sep) {
		return "", fmt.Errorf("task path escapes tasks dir")
	}
	tmp, err := os.CreateTemp(dir, "."+rec.ID+".*.tmp")
	if err != nil {
		return "", err
	}
	tmpName := tmp.Name()
	enc := json.NewEncoder(tmp)
	enc.SetIndent("", "  ")
	if err := enc.Encode(rec); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	if err := os.Rename(tmpName, final); err != nil {
		_ = os.Remove(tmpName)
		return "", err
	}
	priv.AppendPrivAudit(fmt.Sprintf("task id=%s kind=%s state=%s", rec.ID, rec.Kind, rec.State))
	return final, nil
}
