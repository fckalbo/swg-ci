package update

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ManifestFormat is the manifest format this updater reads and scripts/release/build-update-bundle.sh
// writes (W9 item 7 round 3, Q-OLD-UPDATER). A manifest without it, or with another one, is refused:
// a change to what a field means, or a new field an updater must act on, takes a new format.
const ManifestFormat = 1

// Manifest is the signed offline update identity (canonical JSON bytes are signed). It is parsed
// strictly (LoadManifest): a field this updater does not know is refused, never ignored.
type Manifest struct {
	// goblinPins: the bundle's Goblin image pins (config/goblin/IMAGE, bundleGoblinPins), set by Apply
	// from the re-verified staged copy and written into release.env by writeReleaseEnvAtomic (W9
	// Goblin pins). Never part of the signed JSON (unexported).
	goblinPins [][2]string
	// Format is manifest_format, required (ManifestFormat). A pointer, so "absent" (or null) and
	// "0" are told apart in the refusal.
	Format         *int         `json:"manifest_format"`
	ReleaseVersion string       `json:"release_version"`
	GitRef         string       `json:"git_ref"`
	Edition        string       `json:"edition"` // lite | community
	Layout         string       `json:"layout"`
	CreatedAt      string       `json:"created_at"`
	MinFromVersion string       `json:"min_from_version,omitempty"`
	Images         []ImageEntry `json:"images"`
	ConfigPaths    []string     `json:"config_paths,omitempty"`
	Wasm           *WasmEntry   `json:"wasm,omitempty"`
	// ConfigModes (W9 item 7 round 2, Q-MODE): the mode a fresh image gives each installed path
	// (every config path, the Wasm filter's install path config/my_wasm_filter.wasm) and each
	// directory above one ("dir/"), as four octal digits ("0664"). Derived at build time by
	// scripts/release/update_config_paths.py; every installed path and directory must have one.
	ConfigModes  map[string]string `json:"config_modes,omitempty"`
	SBOM         []string          `json:"sbom,omitempty"` // relative paths inside bundle
	Migrations   []MigrationStep   `json:"migrations"`
	AgentPackage *AgentPackageRef  `json:"agent_package,omitempty"`
	SizeBytes    int64             `json:"size_bytes"`
	Members      map[string]string `json:"members"` // relative path -> sha256 hex (no prefix)
}

// ImageEntry names a docker image blob in the bundle.
type ImageEntry struct {
	Name   string `json:"name"`
	Digest string `json:"digest"`
	Bundle string `json:"bundle"` // relative path under images/
}

// WasmEntry pins the Wasm filter bytes.
type WasmEntry struct {
	SHA256 string `json:"sha256"`
	Path   string `json:"path"`
}

// MigrationStep is a named data step; round 2 refuses any reversible:false.
type MigrationStep struct {
	Name       string `json:"name"`
	Reversible bool   `json:"reversible"`
}

// AgentPackageRef may ride in the bundle; round 2 never applies it.
type AgentPackageRef struct {
	Present bool   `json:"present"`
	SHA256  string `json:"sha256,omitempty"`
	Path    string `json:"path,omitempty"`
}

// LoadManifest reads and parses manifest.json (does not verify signature).
func LoadManifest(path string) (*Manifest, []byte, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	m, err := ParseManifest(raw)
	if err != nil {
		return nil, nil, err
	}
	return m, raw, nil
}

// ParseManifest parses manifest bytes strictly (parseManifestStrict) and checks their shape. W9 item
// 7 rebase round, D: VerifyBundle parses the very bytes it checks the signature over and hashes.
func ParseManifest(raw []byte) (*Manifest, error) {
	m, err := parseManifestStrict(raw)
	if err != nil {
		return nil, err
	}
	if err := m.ValidateShape(); err != nil {
		return nil, err
	}
	return m, nil
}

// parseManifestStrict decodes one JSON object into a Manifest: an unknown field (at any depth) is
// refused (manifest_unknown_field), so is data after the object; then the format must be the one
// this updater reads (manifest_format_missing / manifest_format_unknown).
func parseManifestStrict(raw []byte) (*Manifest, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		if strings.HasPrefix(err.Error(), "json: unknown field ") {
			return nil, fmt.Errorf("update: manifest_unknown_field: %s (this updater reads manifest format %d; a field it does not know is refused, not ignored)",
				strings.TrimPrefix(err.Error(), "json: unknown field "), ManifestFormat)
		}
		return nil, fmt.Errorf("update: invalid manifest.json: %w", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, fmt.Errorf("update: invalid manifest.json: data after the manifest object")
	}
	if m.Format == nil {
		return nil, fmt.Errorf("update: manifest_format_missing: the manifest has no manifest_format (this updater reads format %d; a manifest from a pre-format builder is refused)", ManifestFormat)
	}
	if *m.Format != ManifestFormat {
		return nil, fmt.Errorf("update: manifest_format_unknown: manifest_format %d (this updater reads format %d)", *m.Format, ManifestFormat)
	}
	return &m, nil
}

// ValidateShape checks required fields without touching the filesystem.
func (m *Manifest) ValidateShape() error {
	if strings.TrimSpace(m.ReleaseVersion) == "" {
		return fmt.Errorf("update: manifest.release_version is required")
	}
	// W9 min_from_version: absent or "" is no floor; anything else must be a release version
	// (all-whitespace included: present, so refused). VerifyBundle refuses a box below it.
	if m.MinFromVersion != "" {
		if _, err := parseReleaseVersion(m.MinFromVersion); err != nil {
			return fmt.Errorf("update: manifest.min_from_version %q is not a release version: %v", m.MinFromVersion, err)
		}
	}
	if strings.TrimSpace(m.GitRef) == "" {
		return fmt.Errorf("update: manifest.git_ref is required")
	}
	ed := strings.TrimSpace(m.Edition)
	if ed != "lite" && ed != "community" {
		return fmt.Errorf("update: manifest.edition must be lite or community")
	}
	if len(m.Images) == 0 {
		return fmt.Errorf("update: manifest.images must be non-empty")
	}
	for _, img := range m.Images {
		if img.Name == "" || img.Digest == "" || img.Bundle == "" {
			return fmt.Errorf("update: each image needs name, digest, bundle")
		}
		if !strings.HasPrefix(img.Digest, "sha256:") {
			return fmt.Errorf("update: image digest must be sha256:…")
		}
	}
	if m.Members == nil {
		return fmt.Errorf("update: manifest.members is required")
	}
	if m.SizeBytes <= 0 {
		return fmt.Errorf("update: manifest.size_bytes must be positive")
	}
	if m.Migrations == nil {
		m.Migrations = []MigrationStep{}
	}
	return nil
}

var configModeRe = regexp.MustCompile(`^0[0-7]{3}$`)

// installModeKeys lists the paths config_modes must place: each install target (config paths, then
// the Wasm filter) and each directory above one ("dir/"), outermost first.
func (m *Manifest) installModeKeys() []string {
	var rels []string
	for _, raw := range m.ConfigPaths {
		rels = append(rels, filepath.ToSlash(filepath.Clean(raw)))
	}
	if m.Wasm != nil && strings.TrimSpace(m.Wasm.Path) != "" {
		rels = append(rels, wasmLiveRel)
	}
	seen := map[string]bool{}
	var out []string
	for _, rel := range rels {
		parts := strings.Split(rel, "/")
		for i := 1; i < len(parts); i++ {
			if d := strings.Join(parts[:i], "/") + "/"; !seen[d] {
				seen[d] = true
				out = append(out, d)
			}
		}
		if !seen[rel] {
			seen[rel] = true
			out = append(out, rel)
		}
	}
	return out
}

// installMode is the mode config_modes gives key (a path or "dir/").
func (m *Manifest) installMode(key string) (uint32, error) {
	v, ok := m.ConfigModes[key]
	if !ok {
		return 0, fmt.Errorf("update: manifest.config_modes has no mode for %q (the build places every installed path and directory)", key)
	}
	if !configModeRe.MatchString(v) {
		return 0, fmt.Errorf("update: manifest.config_modes[%q] = %q is not a mode like 0644", key, v)
	}
	mode, _ := strconv.ParseUint(v, 8, 32)
	if mode&0o002 != 0 {
		return 0, fmt.Errorf("update: manifest.config_modes[%q] = %q is world-writable", key, v)
	}
	return uint32(mode), nil
}

// ValidateConfigModes (W9 item 7 round 2, Q-MODE): every installed path and directory has a valid
// mode, and nothing else does. VerifyBundle runs it after the members, SBOM and agent checks.
func (m *Manifest) ValidateConfigModes() error {
	keys := m.installModeKeys()
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
		if _, err := m.installMode(k); err != nil {
			return err
		}
	}
	for k := range m.ConfigModes {
		if !want[k] {
			return fmt.Errorf("update: manifest.config_modes names %q, which the update does not install", k)
		}
	}
	return nil
}

// HasIrreversibleMigration reports any reversible:false step (refused in round 2).
func (m *Manifest) HasIrreversibleMigration() bool {
	for _, step := range m.Migrations {
		if !step.Reversible {
			return true
		}
	}
	return false
}

// FileSHA256Hex returns lowercase hex SHA-256 of rel under root (no sha256: prefix).
// Opens with openat2 RESOLVE_NO_SYMLINKS (or Lstat walk) + O_NOFOLLOW|O_NONBLOCK
// and requires a regular file on the opened fd.
func FileSHA256Hex(root, rel string) (string, error) {
	f, err := openUntrustedUnder(root, rel)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// VerifyAgentPackage checks agent_package.sha256 when a file path is present.
// Directory markers (trailing "/") must not carry a sha256. Round 2 never applies
// the agent; this only binds the signed identity.
func VerifyAgentPackage(bundleDir string, m *Manifest) error {
	if m == nil || m.AgentPackage == nil || !m.AgentPackage.Present {
		return nil
	}
	p := strings.TrimSpace(m.AgentPackage.Path)
	want := strings.TrimPrefix(strings.TrimSpace(m.AgentPackage.SHA256), "sha256:")
	if p == "" || strings.HasSuffix(p, "/") {
		if want != "" {
			return fmt.Errorf("update: agent_package.sha256 set but path %q is not a file", p)
		}
		return nil
	}
	p = filepath.Clean(p)
	if strings.HasPrefix(p, "..") || filepath.IsAbs(p) {
		return fmt.Errorf("update: bad agent path %q", p)
	}
	if want == "" {
		return fmt.Errorf("update: agent_package.sha256 required when path is a file")
	}
	got, err := FileSHA256Hex(bundleDir, p)
	if err != nil {
		return fmt.Errorf("update: agent package: %w", err)
	}
	if !strings.EqualFold(got, want) {
		return fmt.Errorf("update: agent_package.sha256 mismatch")
	}
	memberHex, ok := memberDigest(m, p)
	if !ok {
		return fmt.Errorf("update: agent path %q missing from members", p)
	}
	memberHex = strings.TrimPrefix(strings.TrimSpace(memberHex), "sha256:")
	if !strings.EqualFold(got, memberHex) {
		return fmt.Errorf("update: agent members hash does not match file")
	}
	return nil
}

// MigrationsManifestRel is the on-bundle migrations identity file the builder
// always emits; when present it must be bound in members.
const MigrationsManifestRel = "migrations/manifest.json"

// memberDigest looks up a relative path in members (cleaned or raw key).
func memberDigest(m *Manifest, rel string) (string, bool) {
	rel = filepath.Clean(rel)
	if h, ok := m.Members[rel]; ok {
		return h, true
	}
	if h, ok := m.Members[filepath.ToSlash(rel)]; ok {
		return h, true
	}
	return "", false
}

// RequireReferencedInMembers refuses a manifest that names any apply-read path
// (images, wasm, config_paths, sbom, agent payload, migrations manifest) that
// is missing from members. Call before trusting the tree.
func RequireReferencedInMembers(bundleDir string, m *Manifest) error {
	require := func(rel, label string) error {
		rel = filepath.ToSlash(filepath.Clean(rel))
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return fmt.Errorf("update: bad %s path %q", label, rel)
		}
		if _, ok := memberDigest(m, rel); !ok {
			return fmt.Errorf("update: %s %q missing from members", label, rel)
		}
		return nil
	}
	for _, img := range m.Images {
		if err := require(img.Bundle, "image bundle"); err != nil {
			return err
		}
	}
	if m.Wasm != nil && strings.TrimSpace(m.Wasm.Path) != "" {
		if err := require(m.Wasm.Path, "wasm path"); err != nil {
			return err
		}
	}
	for _, rel := range m.ConfigPaths {
		rel = filepath.Clean(rel)
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return fmt.Errorf("update: bad config path %q", rel)
		}
		if err := require(filepath.ToSlash(filepath.Join("config", rel)), "config_paths"); err != nil {
			return err
		}
	}
	for _, rel := range m.SBOM {
		if err := require(rel, "sbom"); err != nil {
			return err
		}
	}
	if m.AgentPackage != nil && m.AgentPackage.Present {
		p := strings.TrimSpace(m.AgentPackage.Path)
		if p != "" && !strings.HasSuffix(p, "/") {
			if err := require(p, "agent path"); err != nil {
				return err
			}
		}
	}
	mig := filepath.Join(bundleDir, MigrationsManifestRel)
	if fi, err := os.Lstat(mig); err == nil && fi.Mode().IsRegular() {
		if err := require(MigrationsManifestRel, "migrations manifest"); err != nil {
			return err
		}
	}
	return nil
}

// RefuseUnlistedBundleFiles refuses any regular file under bundleDir that is
// not in members (except the signed manifest pair). A post-sign pad file fails
// here before any staging copy. Special files (FIFO, socket, device) are
// refused — never skipped — so a planted FIFO cannot hang later opens.
func RefuseUnlistedBundleFiles(bundleDir string, m *Manifest) error {
	return filepath.Walk(bundleDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("update: refusing symlink in bundle at %s", path)
		}
		if info.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("update: refusing special file in bundle at %s", path)
		}
		rel, err := filepath.Rel(bundleDir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if rel == "manifest.json" || rel == "manifest.json.sig" {
			return nil
		}
		if _, ok := memberDigest(m, rel); !ok {
			return fmt.Errorf("update: unlisted file %q not in members", rel)
		}
		return nil
	})
}

// MeasureMemberBytes sums sizes of every members[] file under bundleDir.
func MeasureMemberBytes(bundleDir string, m *Manifest) (int64, error) {
	var total int64
	for rel := range m.Members {
		rel = filepath.Clean(rel)
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return 0, fmt.Errorf("update: bad member path %q", rel)
		}
		fi, err := os.Lstat(filepath.Join(bundleDir, rel))
		if err != nil {
			return 0, fmt.Errorf("update: member %s: %w", rel, err)
		}
		if !fi.Mode().IsRegular() {
			return 0, fmt.Errorf("update: member %s is not a regular file", rel)
		}
		total += fi.Size()
	}
	return total, nil
}

// VerifySizeBytes requires manifest.size_bytes to equal the measured member sum.
func VerifySizeBytes(bundleDir string, m *Manifest) error {
	got, err := MeasureMemberBytes(bundleDir, m)
	if err != nil {
		return err
	}
	if got != m.SizeBytes {
		return fmt.Errorf("update: size_bytes mismatch: manifest %d measured %d", m.SizeBytes, got)
	}
	return nil
}

// VerifyMemberDigests recomputes digests for every members[] entry under bundleDir
// and requires full coverage of every Images[].Bundle and Wasm.Path, with file
// hashes matching Images[].Digest / Wasm.SHA256. Also requires config_paths,
// SBOM, agent (file), and migrations manifest coverage, and refuses unlisted
// regular files.
func VerifyMemberDigests(bundleDir string, m *Manifest) error {
	if err := RequireReferencedInMembers(bundleDir, m); err != nil {
		return err
	}
	if err := RefuseUnlistedBundleFiles(bundleDir, m); err != nil {
		return err
	}
	for rel, want := range m.Members {
		rel = filepath.Clean(rel)
		if strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
			return fmt.Errorf("update: bad member path %q", rel)
		}
		got, err := FileSHA256Hex(bundleDir, rel)
		if err != nil {
			return fmt.Errorf("update: member %s: %w", rel, err)
		}
		want = strings.TrimPrefix(strings.TrimSpace(want), "sha256:")
		if !strings.EqualFold(got, want) {
			return fmt.Errorf("update: member digest mismatch for %s", rel)
		}
	}
	for _, img := range m.Images {
		rel := filepath.Clean(img.Bundle)
		memberHex, ok := memberDigest(m, rel)
		if !ok {
			return fmt.Errorf("update: image bundle %q missing from members", img.Bundle)
		}
		got, err := FileSHA256Hex(bundleDir, rel)
		if err != nil {
			return fmt.Errorf("update: image %s: %w", img.Name, err)
		}
		wantImg := strings.TrimPrefix(strings.TrimSpace(img.Digest), "sha256:")
		memberHex = strings.TrimPrefix(strings.TrimSpace(memberHex), "sha256:")
		if !strings.EqualFold(got, wantImg) {
			return fmt.Errorf("update: image %s digest does not match file hash", img.Name)
		}
		if !strings.EqualFold(got, memberHex) {
			return fmt.Errorf("update: image %s members hash does not match file", img.Name)
		}
	}
	if m.Wasm != nil && strings.TrimSpace(m.Wasm.Path) != "" {
		rel := filepath.Clean(m.Wasm.Path)
		memberHex, ok := memberDigest(m, rel)
		if !ok {
			return fmt.Errorf("update: wasm path %q missing from members", m.Wasm.Path)
		}
		got, err := FileSHA256Hex(bundleDir, rel)
		if err != nil {
			return fmt.Errorf("update: wasm: %w", err)
		}
		wantWasm := strings.TrimPrefix(strings.TrimSpace(m.Wasm.SHA256), "sha256:")
		memberHex = strings.TrimPrefix(strings.TrimSpace(memberHex), "sha256:")
		if !strings.EqualFold(got, wantWasm) {
			return fmt.Errorf("update: wasm sha256 does not match file hash")
		}
		if !strings.EqualFold(got, memberHex) {
			return fmt.Errorf("update: wasm members hash does not match file")
		}
	}
	if err := VerifyAgentPackage(bundleDir, m); err != nil {
		return err
	}
	return nil
}
