package selftest

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

const historyKeep = 30

// Save writes last.json and history/<timestamp>.json (mode 600, dir 700) and keeps the newest 30.
func Save(dir string, r Report) error {
	if err := os.MkdirAll(filepath.Join(dir, "history"), 0o700); err != nil {
		return err
	}
	data, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, ".last.json.tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, "last.json")); err != nil {
		return err
	}
	name := fmt.Sprintf("%s.json", r.StartedAt.UTC().Format("20060102T150405Z"))
	if err := os.WriteFile(filepath.Join(dir, "history", name), data, 0o600); err != nil {
		return err
	}
	entries, _ := filepath.Glob(filepath.Join(dir, "history", "*.json"))
	sort.Strings(entries)
	for len(entries) > historyKeep {
		_ = os.Remove(entries[0])
		entries = entries[1:]
	}
	return nil
}
