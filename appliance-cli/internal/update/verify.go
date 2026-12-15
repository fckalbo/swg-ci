package update

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// VerifyResult is a successful verify-before-write outcome (nothing staged yet).
type VerifyResult struct {
	Manifest       *Manifest
	ManifestRaw    []byte
	ManifestSHA256 string
	BundleDir      string
}

// VerifyBundle runs §1.2 verify-before-write against a bundle directory.
// Nothing is written under the update root or Docker store on failure or success
// of verify alone (caller stages after this returns).
//
// Trusts only the pinned on-box key (CosignPubPath). RELEASE.pub inside the
// bundle is informational and never used.
//
// installedVersion must be a non-empty parseable release version — an empty or
// unreadable installed version refuses (no downgrade-gate skip).
func VerifyBundle(bundleDir string, deps Deps, installedVersion string) (*VerifyResult, error) {
	installedVersion = strings.TrimSpace(installedVersion)
	if installedVersion == "" {
		return nil, fmt.Errorf("update: installed version empty; refuse verify (downgrade gate)")
	}
	if _, err := parseReleaseVersion(installedVersion); err != nil {
		return nil, fmt.Errorf("update: installed version unparseable %q: %w", installedVersion, err)
	}

	bundleDir = filepath.Clean(bundleDir)
	fi, err := os.Lstat(bundleDir)
	if err != nil {
		return nil, fmt.Errorf("update: bundle: %w", err)
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return nil, fmt.Errorf("update: refusing symlink bundle path")
	}
	if !fi.IsDir() {
		return nil, fmt.Errorf("update: bundle must be a directory")
	}

	manifestPath := filepath.Join(bundleDir, "manifest.json")
	sigPath := filepath.Join(bundleDir, "manifest.json.sig")
	m, raw, err := LoadManifest(manifestPath)
	if err != nil {
		return nil, err
	}
	if m.HasIrreversibleMigration() {
		return nil, fmt.Errorf("update: refuse irreversible migration in round 2 (reversible:false present)")
	}

	key := CosignPubPath()
	if _, err := os.Stat(key); err != nil {
		return nil, fmt.Errorf("update: pinned public key missing at %s", PinnedCosignPub)
	}
	if _, err := os.Stat(sigPath); err != nil {
		return nil, fmt.Errorf("update: missing manifest.json.sig")
	}
	if deps.CosignVerify == nil {
		return nil, fmt.Errorf("update: cosign verify not configured")
	}
	if err := deps.CosignVerify(key, manifestPath, sigPath); err != nil {
		return nil, fmt.Errorf("update: signature verification failed: %w", err)
	}

	if err := VerifyMemberDigests(bundleDir, m); err != nil {
		return nil, err
	}
	if err := VerifySizeBytes(bundleDir, m); err != nil {
		return nil, err
	}
	if err := VerifySBOM(bundleDir, m); err != nil {
		return nil, err
	}
	// AgentPackage.SHA256 is also checked inside VerifyMemberDigests; keep the
	// explicit call at the verify gate so a missing field fails before stage.
	if err := VerifyAgentPackage(bundleDir, m); err != nil {
		return nil, err
	}

	manHex, err := FileSHA256Hex(bundleDir, "manifest.json")
	if err != nil {
		return nil, err
	}

	cmp, err := CompareReleaseVersions(m.ReleaseVersion, installedVersion)
	if err != nil {
		return nil, err
	}
	if cmp <= 0 {
		return nil, fmt.Errorf("update: refuse downgrade/replay: bundle %s is not newer than installed %s", m.ReleaseVersion, installedVersion)
	}

	st, err := LoadState()
	if err != nil {
		return nil, err
	}
	if st.LastAppliedSHA256 != "" && strings.EqualFold(st.LastAppliedSHA256, manHex) {
		return nil, fmt.Errorf("update: refuse replay: manifest sha256 already applied")
	}
	if st.LastAppliedVersion != "" {
		cmp, err := CompareReleaseVersions(m.ReleaseVersion, st.LastAppliedVersion)
		if err != nil {
			return nil, fmt.Errorf("update: last applied version unparseable %q: %w", st.LastAppliedVersion, err)
		}
		if cmp <= 0 {
			return nil, fmt.Errorf("update: refuse downgrade/replay: bundle %s is not newer than last applied %s", m.ReleaseVersion, st.LastAppliedVersion)
		}
	}

	return &VerifyResult{
		Manifest:       m,
		ManifestRaw:    raw,
		ManifestSHA256: manHex,
		BundleDir:      bundleDir,
	}, nil
}
