package update

import (
	"fmt"
	"strconv"
	"strings"
)

// CompareReleaseVersions returns -1 if a<b, 0 if equal, 1 if a>b.
// Accepts optional leading "r" and optional "+N" build metadata (numeric).
func CompareReleaseVersions(a, b string) (int, error) {
	aa, err := parseReleaseVersion(a)
	if err != nil {
		return 0, fmt.Errorf("update: left version: %w", err)
	}
	bb, err := parseReleaseVersion(b)
	if err != nil {
		return 0, fmt.Errorf("update: right version: %w", err)
	}
	for i := 0; i < 3; i++ {
		if aa.core[i] < bb.core[i] {
			return -1, nil
		}
		if aa.core[i] > bb.core[i] {
			return 1, nil
		}
	}
	if aa.build < bb.build {
		return -1, nil
	}
	if aa.build > bb.build {
		return 1, nil
	}
	return 0, nil
}

type releaseVersion struct {
	core  [3]int
	build int
}

func parseReleaseVersion(s string) (releaseVersion, error) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "r")
	s = strings.TrimPrefix(s, "R")
	if s == "" {
		return releaseVersion{}, fmt.Errorf("empty")
	}
	main, meta, hasMeta := strings.Cut(s, "+")
	parts := strings.Split(main, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return releaseVersion{}, fmt.Errorf("want major.minor.patch, got %q", s)
	}
	var v releaseVersion
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return releaseVersion{}, fmt.Errorf("bad numeric part %q", p)
		}
		v.core[i] = n
	}
	if hasMeta {
		n, err := strconv.Atoi(meta)
		if err != nil || n < 0 {
			return releaseVersion{}, fmt.Errorf("bad +build %q", meta)
		}
		v.build = n
	}
	return v, nil
}
