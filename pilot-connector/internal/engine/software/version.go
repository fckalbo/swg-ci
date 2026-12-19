package software

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/diagnostics"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
)

// RunningVersion is the agent build label compared for F-117 self-downgrade refusal.
// Tests may override it; production reads diagnostics.Version (stamped at packaging).
var RunningVersion = func() string { return diagnostics.Version }

// refuseSelfDowngrade refuses a signed software entry for this agent whose version is lower
// than the running build (F-117).
func refuseSelfDowngrade(pkg domain.SoftwareBrowser) error {
	id := strings.ToLower(strings.TrimSpace(pkg.ID))
	if id != SelfSoftwareID {
		return nil
	}
	running := strings.TrimSpace(RunningVersion())
	want := strings.TrimSpace(pkg.Version)
	if running == "" || want == "" {
		return &pin.Refusal{
			Code:   "software:" + SelfSoftwareID + ":version_unreadable",
			Reason: "cannot compare agent versions for downgrade refusal",
		}
	}
	cmp, err := compareVersions(want, running)
	if err != nil {
		return &pin.Refusal{
			Code:   "software:" + SelfSoftwareID + ":version_unreadable",
			Reason: err.Error(),
		}
	}
	if cmp < 0 {
		return &pin.Refusal{
			Code:   "software:" + SelfSoftwareID + ":downgrade",
			Reason: fmt.Sprintf("refusing agent downgrade from %s to %s", running, want),
		}
	}
	return nil
}

// compareVersions returns -1 if a < b, 0 if equal, 1 if a > b.
// A trailing "-lab" suffix is treated as its base version (1.2.0-lab == 1.2.0) so the
// packaging label does not block same-base installs. Other pre-release suffixes keep
// semver-like ordering (no pre-release is newer than one with a pre-release).
func compareVersions(a, b string) (int, error) {
	aCore, aPre := splitVersion(a)
	bCore, bPre := splitVersion(b)
	ap, err := parseDots(aCore)
	if err != nil {
		return 0, err
	}
	bp, err := parseDots(bCore)
	if err != nil {
		return 0, err
	}
	n := len(ap)
	if len(bp) > n {
		n = len(bp)
	}
	for i := 0; i < n; i++ {
		var av, bv int
		if i < len(ap) {
			av = ap[i]
		}
		if i < len(bp) {
			bv = bp[i]
		}
		if av < bv {
			return -1, nil
		}
		if av > bv {
			return 1, nil
		}
	}
	if aPre == bPre {
		return 0, nil
	}
	// No pre-release is newer than one with a pre-release (1.0.0 > 1.0.0-rc1).
	if aPre == "" {
		return 1, nil
	}
	if bPre == "" {
		return -1, nil
	}
	if aPre < bPre {
		return -1, nil
	}
	if aPre > bPre {
		return 1, nil
	}
	return 0, nil
}

// splitVersion returns the numeric core and optional pre-release. A sole "-lab" suffix
// is stripped (parsed as the base version) per F-117 packaging labels.
func splitVersion(v string) (core, pre string) {
	v = strings.TrimSpace(v)
	if i := strings.IndexByte(v, '-'); i >= 0 {
		core, pre = v[:i], v[i+1:]
		if strings.EqualFold(pre, "lab") {
			return core, ""
		}
		return core, pre
	}
	return v, ""
}

func parseDots(core string) ([]int, error) {
	if core == "" {
		return nil, fmt.Errorf("empty version")
	}
	parts := strings.Split(core, ".")
	out := make([]int, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, fmt.Errorf("empty version segment")
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("non-numeric version segment %q", p)
		}
		out = append(out, n)
	}
	return out, nil
}
