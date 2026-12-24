package update

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

// RunCLI implements `amastan update status|verify|apply|rollback|precheck`.
func RunCLI(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		fmt.Fprintln(stderr, "usage: amastan update status|verify PATH|apply PATH|rollback|precheck PATH [--json]")
		return 2
	}
	sub, rest := args[0], args[1:]
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(stderr)
	jsonOut := fs.Bool("json", false, "machine-readable JSON")
	_ = fs.Parse(rest)
	pos := fs.Args()

	switch sub {
	case "status":
		st, err := ReadStatus()
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		if *jsonOut {
			enc := json.NewEncoder(stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return 0
		}
		prev := st.PreviousVersion
		switch {
		case !st.PreviousKept:
			prev = "none"
		case prev == "":
			prev = "unknown"
		}
		rb := "no"
		if st.RollbackAvailable {
			rb = "yes"
		}
		fmt.Fprintf(stdout, "phase=%s installed=%s previous=%s rollback=%s\n", st.Phase, st.InstalledVersion, prev, rb)
		return 0
	case "verify":
		if len(pos) != 1 {
			fmt.Fprintln(stderr, "usage: amastan update verify PATH")
			return 2
		}
		deps := DefaultDeps()
		installed, err := RequireInstalledVersion(deps)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		vr, err := VerifyBundle(pos[0], deps, installed)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 1
		}
		// W9-4 R3b: the Admin UI update page reads these from verify, before Install is pressed.
		warnings := PreCheckWarnings(vr.Manifest, deps)
		if *jsonOut {
			_ = json.NewEncoder(stdout).Encode(verifyJSON(vr, warnings))
			return 0
		}
		printWarnings(stdout, warnings)
		fmt.Fprintf(stdout, "OK %s edition=%s sha256=%s\n", vr.Manifest.ReleaseVersion, vr.Manifest.Edition, vr.ManifestSHA256)
		return 0
	case "precheck":
		if len(pos) != 1 {
			fmt.Fprintln(stderr, "usage: amastan update precheck PATH")
			return 2
		}
		return runPrecheck(pos[0], stdout, stderr, *jsonOut)
	case "apply":
		if len(pos) != 1 {
			fmt.Fprintln(stderr, "usage: amastan update apply PATH")
			return 2
		}
		return runApplyViaPriv(pos[0], stdout, stderr, *jsonOut)
	case "rollback":
		return runRollbackViaPriv(stdout, stderr, *jsonOut)
	default:
		fmt.Fprintf(stderr, "unknown update subcommand %q\n", sub)
		return 2
	}
}

// verifyJSON is `amastan update verify --json`: the verified bundle and the pre-check warnings
// (always a list; a warning never refuses).
func verifyJSON(vr *VerifyResult, warnings []Warning) map[string]any {
	return map[string]any{
		"ok":              true,
		"release_version": vr.Manifest.ReleaseVersion,
		"manifest_sha256": vr.ManifestSHA256,
		"edition":         vr.Manifest.Edition,
		"agent_deferred":  vr.Manifest.AgentPackage != nil && vr.Manifest.AgentPackage.Present,
		"warnings":        warningsJSON(warnings),
	}
}

func runPrecheck(bundlePath string, stdout, stderr io.Writer, jsonOut bool) int {
	deps := DefaultDeps()
	installed, err := RequireInstalledVersion(deps)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := precheckFreeSpace(bundlePath, deps); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	vr, err := VerifyBundle(bundlePath, deps, installed)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := SharedPreCheck(vr.Manifest, deps); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	// W9-4 §7.1: warnings never refuse; they are said before the operator updates.
	warnings := PreCheckWarnings(vr.Manifest, deps)
	if jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"ok": true, "release_version": vr.Manifest.ReleaseVersion, "warnings": warningsJSON(warnings),
		})
	} else {
		printWarnings(stdout, warnings)
		fmt.Fprintln(stdout, "OK precheck")
	}
	return 0
}

func runApplyViaPriv(bundlePath string, stdout, stderr io.Writer, jsonOut bool) int {
	abs, err := filepath.Abs(bundlePath)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	// Verify, copy and amastan-priv apply read the bundle: hold the intent across all three.
	releaseIntent, err := HoldIntent()
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	defer releaseIntent()
	deps := DefaultDeps()
	installed, err := RequireInstalledVersion(deps)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	// Verify-before-write: read the bundle IN PLACE; refuse before any copy under
	// /var/lib/amastan/update (tampered → zero content bytes under the update root).
	if err := precheckFreeSpace(abs, deps); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	vr, err := VerifyBundle(abs, deps, installed)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	if err := SharedPreCheck(vr.Manifest, deps); err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	// W9-4 §7.1: said before the switch, never a refusal (the Directory health row repeats it after).
	warnings := PreCheckWarnings(vr.Manifest, deps)
	if !jsonOut {
		printWarnings(stderr, warnings)
	}

	staged, err := StageBundleAfterVerify(abs, vr.Manifest)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	logical, err := logicalUpdatePath(staged)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	code, out := invokePriv(priv.VerbUpdateApply, logical, priv.UpdateStartedByArg(priv.UpdateStartedByCLI))
	if jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{
			"exit": code, "output": strings.TrimSpace(out), "warnings": warningsJSON(warnings),
		})
	} else if strings.TrimSpace(out) != "" {
		fmt.Fprintln(stdout, strings.TrimSpace(out))
	}
	if code != 0 {
		fmt.Fprintln(stderr, "update apply failed")
		return 1
	}
	return 0
}

func logicalUpdatePath(abs string) (string, error) {
	abs = filepath.Clean(abs)
	root := Root()
	if abs == root || strings.HasPrefix(abs, root+string(os.PathSeparator)) {
		rel, err := filepath.Rel(root, abs)
		if err != nil {
			return "", err
		}
		return filepath.Join(UpdateRootLogical, rel), nil
	}
	logical := UpdateRootLogical
	if abs == logical || strings.HasPrefix(abs, logical+string(os.PathSeparator)) {
		return abs, nil
	}
	return "", fmt.Errorf("update: staged path %s is not under update root", abs)
}

func runRollbackViaPriv(stdout, stderr io.Writer, jsonOut bool) int {
	code, out := invokePriv(priv.VerbUpdateRollback, priv.UpdateStartedByArg(priv.UpdateStartedByCLI))
	if jsonOut {
		_ = json.NewEncoder(stdout).Encode(map[string]any{"exit": code, "output": strings.TrimSpace(out)})
	} else if strings.TrimSpace(out) != "" {
		fmt.Fprintln(stdout, strings.TrimSpace(out))
	}
	if code != 0 {
		fmt.Fprintln(stderr, "update rollback failed")
		return 1
	}
	return 0
}

func invokePriv(verb string, args ...string) (int, string) {
	bin := diskencrypt.DefaultPrivBin
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_PRIV_BIN"); ok && strings.TrimSpace(p) != "" {
		bin = strings.TrimSpace(p)
	}
	cmd := exec.Command(bin, append([]string{verb}, args...)...) //nolint:gosec
	out, err := cmd.CombinedOutput()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(out)
		}
		return 1, err.Error() + "\n" + string(out)
	}
	return 0, string(out)
}

// StatusJSON is used by the sidecar status API shape.
type StatusJSON struct {
	Phase          string `json:"phase"`
	ReleaseVersion string `json:"release_version,omitempty"`
	// LastAppliedVersion / LastAppliedSHA256: the last update confirmed healthy (kept while a newer
	// one runs, fails or is rolled back; replaced only when a new one is healthy).
	LastAppliedVersion string `json:"last_applied_version,omitempty"`
	LastAppliedSHA256  string `json:"last_applied_sha256,omitempty"`
	// PreviousKept: the slot a manual rollback restores is kept (rollbackpoint.go: a pending
	// rollback point, else previous/). PreviousVersion: the version it records; "" when it records
	// none (shown as unknown).
	PreviousKept    bool   `json:"previous_kept"`
	PreviousVersion string `json:"previous_version,omitempty"`
	// RollbackAvailable: a rollback would change something, so it is offered and accepted: the
	// slot is kept and is a pending rollback point, or an unfinished rollback, or records a version
	// that is unknown or differs from the installed one. False when it records the version running
	// now (e.g. after a rollback from it): rolling back to it would do nothing.
	RollbackAvailable bool   `json:"rollback_available"`
	TaskID            string `json:"task_id,omitempty"`
	InstalledVersion  string `json:"installed_version,omitempty"`
	PinnedKey         string `json:"pinned_key"`
}

// ReadStatus builds a status document for CLI/API.
func ReadStatus() (*StatusJSON, error) {
	st, err := LoadState()
	if err != nil {
		return nil, err
	}
	// The rollback target is what a manual Rollback restores (a pending rollback point, else
	// previous/release.env), not state.json's previous_version.
	src, err := rollbackSourceFor(st)
	if err != nil {
		return nil, err
	}
	prevVersion, kept, err := slotRelease(src)
	if err != nil {
		return nil, err
	}
	out := &StatusJSON{
		Phase:              st.Phase,
		ReleaseVersion:     st.ReleaseVersion,
		LastAppliedVersion: st.LastAppliedVersion,
		LastAppliedSHA256:  st.LastAppliedSHA256,
		PreviousKept:       kept,
		PreviousVersion:    prevVersion,
		TaskID:             st.TaskID,
		PinnedKey:          PinnedCosignPub,
	}
	if v, err := installedReleaseVersion(); err == nil {
		out.InstalledVersion = v
	}
	out.RollbackAvailable = kept && !sameAsInstalled(st, src, prevVersion, out.InstalledVersion)
	return out, nil
}

// sameAsInstalled: a rollback from slot (recording version) would do nothing, because previous/
// records the release version installed now. A pending rollback point or an unfinished rollback
// is never "the same" (its files may not all be back), nor is a version that is unknown on either
// side (it might still differ).
func sameAsInstalled(st *State, slot, version, installed string) bool {
	if slot != previousName || (st != nil && st.Phase == PhaseRollingBack) || version == "" || installed == "" {
		return false
	}
	cmp, err := CompareReleaseVersions(version, installed)
	return err == nil && cmp == 0
}
