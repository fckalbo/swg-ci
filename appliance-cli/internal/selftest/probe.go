package selftest

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

//go:embed sidecar_probe_catalog.json
var sidecarProbeCatalogJSON []byte

// sidecarProbeCatalog is the declared in-app self-test list (golden: sidecar_probe_catalog.json).
var sidecarProbeCatalog []Check

func init() {
	if err := json.Unmarshal(sidecarProbeCatalogJSON, &sidecarProbeCatalog); err != nil {
		panic(fmt.Sprintf("sidecar_probe_catalog.json: %v", err))
	}
}

// reconcileProbeChecks fills missing catalog IDs as FAIL and keeps any extra probe IDs (never drops a reported FAIL).
func reconcileProbeChecks(got []Check) []Check {
	inCatalog := make(map[string]struct{}, len(sidecarProbeCatalog))
	for _, exp := range sidecarProbeCatalog {
		inCatalog[exp.ID] = struct{}{}
	}
	byID := make(map[string]Check, len(got))
	var extras []Check
	for _, c := range got {
		if c.ID == "" {
			continue
		}
		if _, ok := inCatalog[c.ID]; ok {
			byID[c.ID] = c
		} else {
			extras = append(extras, c)
		}
	}
	out := make([]Check, 0, len(sidecarProbeCatalog)+len(extras))
	for _, exp := range sidecarProbeCatalog {
		if c, ok := byID[exp.ID]; ok {
			if c.Title == "" {
				c.Title = exp.Title
			}
			out = append(out, c)
			continue
		}
		out = append(out, Check{
			ID: exp.ID, Title: exp.Title, Status: Fail,
			Detail: "check missing from probe output (crashed or timed out before reporting)",
			Fix:    "amastan status · docker compose restart sidecar-a",
		})
	}
	sort.SliceStable(extras, func(i, j int) bool { return extras[i].ID < extras[j].ID })
	return append(out, extras...)
}

// ParseProbe reads `python -m app.selftest.probe --json` output (last JSON line wins: the app may log
// before it). If the probe could not run, one failing check says so instead of silently dropping it.
func ParseProbe(out string, execErr error) []Check {
	var last string
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "{") {
			last = strings.TrimSpace(line)
		}
	}
	var doc struct {
		Checks []Check `json:"checks"`
	}
	if last == "" || json.Unmarshal([]byte(last), &doc) != nil || len(doc.Checks) == 0 {
		detail := "in-app checks could not run"
		if execErr != nil {
			detail += ": " + firstLine(out, execErr)
		}
		return []Check{{ID: "ST-00", Title: "Sidecar self-test probe", Status: Fail, Detail: detail,
			Fix: "amastan status · is the sidecar running?"}}
	}
	return reconcileProbeChecks(doc.Checks)
}

// Probe runs the in-app checks inside the given sidecar container.
func (r *Runner) Probe(container string) []Check {
	out, err := r.Exec("docker", "exec", container, "python3", "-m", "app.selftest.probe", "--json")
	return ParseProbe(out, err)
}
