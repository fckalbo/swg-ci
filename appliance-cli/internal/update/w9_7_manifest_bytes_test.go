package update_test

// W9 item 7 rebase round, D (RULINGS (CTO) W9 ITEM 7 GROK ROUND, P3 the signature over the parsed
// bytes): VerifyBundle reads manifest.json once, checks the signature over those same bytes, takes
// ManifestSHA256 from them, then parses them. A manifest.json swapped after the read is refused, or
// is never the one parsed or hashed: the result's Manifest, ManifestRaw and ManifestSHA256 are the
// bytes the signature was checked over.
//
// The swap is made from inside deps.CosignVerify (the step between the read and the hash today).
// The check is unchanged: it is still the real cosign verify-blob of baseDeps over the artifact it
// is given.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

func w97dSum(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// w97dRequireBound: a verify that passed returned the bytes the signature was checked over (read
// from the artifact when cosign ran), parsed and hashed.
func w97dRequireBound(t *testing.T, vr *update.VerifyResult, checked []byte) {
	t.Helper()
	if !bytes.Equal(vr.ManifestRaw, checked) {
		t.Errorf("ManifestRaw is not the bytes the signature was checked over:\n raw     %q\n checked %q", vr.ManifestRaw, checked)
	}
	if vr.ManifestSHA256 != w97dSum(vr.ManifestRaw) {
		t.Errorf("ManifestSHA256 %s is not the sha256 of ManifestRaw (%s): the replay gate and the state would name other bytes", vr.ManifestSHA256, w97dSum(vr.ManifestRaw))
	}
	var want update.Manifest
	if err := json.Unmarshal(checked, &want); err != nil {
		t.Fatalf("the checked bytes: %v", err)
	}
	if vr.Manifest.GitRef != want.GitRef || vr.Manifest.ReleaseVersion != want.ReleaseVersion {
		t.Errorf("the parsed manifest (git_ref %q, %s) is not the one the signature was checked over (git_ref %q, %s)",
			vr.Manifest.GitRef, vr.Manifest.ReleaseVersion, want.GitRef, want.ReleaseVersion)
	}
}

// An unsigned manifest read first, the signed one put back before the signature check: refused, or
// the unsigned one is never what verify returns.
func TestW97DAManifestSwappedAfterTheReadIsNeverTheOneParsed(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "community", "1.1.0", keys, false)
	path := filepath.Join(bundle, "manifest.json")
	signed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var man map[string]any
	if err := json.Unmarshal(signed, &man); err != nil {
		t.Fatal(err)
	}
	man["git_ref"] = "w97d-forged-not-signed"
	forged, err := json.MarshalIndent(man, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, forged, 0o644); err != nil {
		t.Fatal(err)
	}
	deps := baseDeps(t)
	check := deps.CosignVerify
	var checked []byte
	deps.CosignVerify = func(key, artifact, sig string) error {
		if err := os.WriteFile(path, signed, 0o644); err != nil { // the swap back to the signed bytes
			return err
		}
		checked, _ = os.ReadFile(artifact)
		return check(key, artifact, sig)
	}
	vr, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err != nil {
		return // refused: the bytes read were not the signed ones
	}
	if vr.Manifest.GitRef == "w97d-forged-not-signed" || bytes.Equal(vr.ManifestRaw, forged) {
		t.Fatalf("verify passed and returned the unsigned manifest read before the swap (git_ref %q)", vr.Manifest.GitRef)
	}
	w97dRequireBound(t, vr, checked)
}

// The signed manifest checked, other bytes put in its place after the check: the hash (the replay
// gate's and the state's manifest_sha256) is still the checked bytes', or verify refuses.
func TestW97DAManifestSwappedAfterTheSignatureCheckIsNeverTheOneHashed(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "community", "1.1.0", keys, false)
	path := filepath.Join(bundle, "manifest.json")
	deps := baseDeps(t)
	check := deps.CosignVerify
	var checked []byte
	deps.CosignVerify = func(key, artifact, sig string) error {
		checked, _ = os.ReadFile(artifact)
		err := check(key, artifact, sig)
		if werr := os.WriteFile(path, []byte("{\"w97d\":\"swapped after the signature check\"}\n"), 0o644); werr != nil {
			return werr
		}
		return err
	}
	vr, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err != nil {
		return // refused
	}
	w97dRequireBound(t, vr, checked)
}

// No swap: the bytes cosign checks are the bytes verify returns (the design holds on the plain path).
func TestW97DTheSignatureIsCheckedOverTheBytesVerifyReturns(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "community", "1.1.0", keys, false)
	deps := baseDeps(t)
	check := deps.CosignVerify
	var checked []byte
	deps.CosignVerify = func(key, artifact, sig string) error {
		checked, _ = os.ReadFile(artifact)
		return check(key, artifact, sig)
	}
	vr, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	w97dRequireBound(t, vr, checked)
}
