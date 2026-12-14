package setup

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var zoneinfoRoot = "/usr/share/zoneinfo"

// SetZoneinfoRootForTest overrides zoneinfo for unit tests.
func SetZoneinfoRootForTest(root string) {
	zoneinfoRoot = root
}

// ResetZoneinfoRootForTest restores default zoneinfo path.
func ResetZoneinfoRootForTest() {
	zoneinfoRoot = "/usr/share/zoneinfo"
}

// ValidateTimezone checks tz against system zoneinfo.
func ValidateTimezone(tz string) error {
	tz = strings.TrimSpace(tz)
	if tz == "" {
		return fmt.Errorf("time zone is required")
	}
	if _, err := loadLocation(tz); err != nil {
		return fmt.Errorf("time zone %q is not valid", tz)
	}
	return nil
}

func loadLocation(name string) (*time.Location, error) {
	path := filepath.Join(zoneinfoRoot, name)
	data, err := os.ReadFile(path)
	if err != nil {
		if _, err2 := time.LoadLocation(name); err2 == nil {
			return time.LoadLocation(name)
		}
		return nil, err
	}
	return time.LoadLocationFromTZData(name, data)
}

// SearchTimezones returns up to limit zone names containing query (case-insensitive prefix).
func SearchTimezones(query string, limit int) []string {
	query = strings.ToLower(strings.TrimSpace(query))
	if query == "" {
		return nil
	}
	var out []string
	_ = filepath.Walk(zoneinfoRoot, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(zoneinfoRoot, path)
		if err != nil {
			return nil
		}
		name := filepath.ToSlash(rel)
		if strings.HasPrefix(name, "posix/") || strings.HasPrefix(name, "right/") {
			return nil
		}
		low := strings.ToLower(name)
		if strings.HasPrefix(low, query) || strings.Contains(low, query) {
			out = append(out, name)
			if len(out) >= limit {
				return fmt.Errorf("stop")
			}
		}
		return nil
	})
	return out
}
