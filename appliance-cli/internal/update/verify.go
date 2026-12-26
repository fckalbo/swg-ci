package update

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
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

	sigPath := filepath.Join(bundleDir, "manifest.json.sig")
	// W9 item 7 rebase round, D: manifest.json is read once (no symlink followed, size-capped); the
	// signature is checked over a private copy of those bytes, ManifestSHA256 is theirs, and they are
	// what is parsed. A file swapped after the read is never the one checked, parsed or hashed.
	raw, err := readBundleManifest(bundleDir)
	if err != nil {
		return nil, err
	}
	m, err := ParseManifest(raw)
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
	if err := cosignVerifyBytes(deps, key, raw, sigPath); err != nil {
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
	if err := m.ValidateConfigModes(); err != nil {
		return nil, err
	}
	// W9 Goblin pins: a bundle without its Goblin image pins, or with pins that do not parse, is
	// refused here (Apply reads them again from the staged copy for release.env).
	if _, err := bundleGoblinPins(bundleDir, m); err != nil {
		return nil, err
	}

	sum := sha256.Sum256(raw)
	manHex := hex.EncodeToString(sum[:])

	cmp, err := CompareReleaseVersions(m.ReleaseVersion, installedVersion)
	if err != nil {
		return nil, err
	}
	if cmp <= 0 {
		return nil, fmt.Errorf("update: refuse downgrade/replay: bundle %s is not newer than installed %s", m.ReleaseVersion, installedVersion)
	}
	// W9 min_from_version: the bundle's floor (shape checked in ValidateShape); installed == floor passes.
	if floor := strings.TrimSpace(m.MinFromVersion); floor != "" {
		cmp, err := CompareReleaseVersions(installedVersion, floor)
		if err != nil {
			return nil, err
		}
		if cmp < 0 {
			return nil, fmt.Errorf("update: refuse: bundle %s needs at least %s installed (min_from_version), this appliance runs %s; apply the %s release (or newer) first, then this one", m.ReleaseVersion, floor, installedVersion, floor)
		}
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

// readBundleManifest reads bundleDir/manifest.json once: no symlink followed, a regular file of at
// most maxBundleControlFileBytes.
func readBundleManifest(bundleDir string) ([]byte, error) {
	f, err := openUntrustedUnder(bundleDir, "manifest.json")
	if err != nil {
		return nil, fmt.Errorf("update: manifest.json: %w", err)
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxBundleControlFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("update: manifest.json: %w", err)
	}
	if int64(len(raw)) > maxBundleControlFileBytes {
		return nil, fmt.Errorf("update: manifest.json is larger than %d bytes", maxBundleControlFileBytes)
	}
	return raw, nil
}

// cosignVerifyBytes checks the signature over raw: cosign is given a private copy (0600, in a
// private 0700 directory outside the update root, removed afterwards), never the bundle's path.
func cosignVerifyBytes(deps Deps, key string, raw []byte, sigPath string) (err error) {
	dir, err := os.MkdirTemp("", "amastan-manifest-verify.")
	if err != nil {
		return err
	}
	defer func() {
		if rerr := os.RemoveAll(dir); rerr != nil && err == nil {
			err = rerr
		}
	}()
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	copyPath := filepath.Join(dir, "manifest.json")
	if err := os.WriteFile(copyPath, raw, 0o600); err != nil {
		return err
	}
	return deps.CosignVerify(key, copyPath, sigPath)
}
