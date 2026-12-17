package update

import (
	"errors"
	"os"
	"strings"
)

// PreviousRelease reports the slot a manual rollback restores in the current state
// (rollbackSourceFor: a pending rollback point, else previous/). kept is true when that slot's
// release.env is a regular file (reached without following a symlink). version is the release
// version it records (AMASTAN_RELEASE_VERSION, or a tag of the release version shape), or "" when
// it records none that parses: callers then show the version as unknown, never a guess (not the
// state's last applied version, which is the one being left).
func PreviousRelease() (version string, kept bool, err error) {
	st, err := LoadState()
	if err != nil {
		return "", false, err
	}
	src, err := rollbackSourceFor(st)
	if err != nil {
		return "", false, err
	}
	return slotRelease(src)
}

// slotRelease reads the release version the slot's release.env records.
func slotRelease(slot string) (version string, kept bool, err error) {
	body, err := readSlotReleaseEnv(slot)
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return releaseVersionInEnv(body), true, nil
}

// releaseVersionInEnv parses release.env lines (KEY=VALUE, # comments) and returns the release
// version they record, or "" when there is none of the release version shape.
func releaseVersionInEnv(body []byte) string {
	vars := map[string]string{}
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		vars[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	v, err := releaseVersionFromEnv(vars)
	if err != nil {
		return ""
	}
	if _, err := parseReleaseVersion(v); err != nil {
		return ""
	}
	return v
}
