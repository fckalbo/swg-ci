package update

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
)

// previousReleaseEnvRel is the release.env snapshotPrevious keeps: the one file Rollback restores.
const previousReleaseEnvRel = "previous/release.env"

// PreviousRelease reports the slot Rollback would restore. kept is true when
// <update root>/previous/release.env is a regular file (reached without following a symlink).
// version is the release version that file records (AMASTAN_RELEASE_VERSION, or a tag of the
// release version shape), or "" when it records none that parses: callers then show the version
// as unknown, never a guess (not the state's last applied version, which is the one being left).
func PreviousRelease() (version string, kept bool, err error) {
	body, err := readPreviousReleaseEnv()
	if errors.Is(err, os.ErrNotExist) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return releaseVersionInEnv(body), true, nil
}

func readPreviousReleaseEnv() ([]byte, error) {
	f, err := openUntrustedUnder(Root(), previousReleaseEnvRel)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxReleaseEnvBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxReleaseEnvBytes {
		return nil, fmt.Errorf("update: %s is larger than %d bytes", previousReleaseEnvRel, maxReleaseEnvBytes)
	}
	return raw, nil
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
