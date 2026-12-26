package update

// W9 Goblin pins (RULING (CTO) Q-GOBLIN-BRIDGE (B), FINDING UPDATE-GOBLIN-PINS-KEPT P1). The
// stack start takes the Goblin images from release.env (GOBLIN_CONTROL_IMAGE, GOBLIN_RUNNER_IMAGE;
// GOBLIN_VENDORED_COMMIT beside them), which the image build writes from config/goblin/IMAGE
// (scripts/release/write-release-env-from-manifest.sh). An update that kept those lines ran the
// base release's Goblin images under the new Goblin compose file. The bundle ships its
// config/goblin/IMAGE (UPDATE_CONFIG_PATHS); the update reads it, strictly, from the verified bundle
// and puts the three pins into release.env. A bundle without it, or with one that does not parse,
// is refused before anything changes. The rollback point keeps the old release.env bytes as before.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"path"
	"regexp"
	"strings"
)

// goblinImageRel is config/goblin/IMAGE as a config_paths entry (install-root relative); the
// bundle member is config/<it>.
const goblinImageRel = "config/goblin/IMAGE"

// maxGoblinImageBytes caps the read: the file is four short lines.
const maxGoblinImageBytes = 4096

var (
	goblinCommitRe  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	goblinControlRe = regexp.MustCompile(`^goblin-control:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
	goblinRunnerRe  = regexp.MustCompile(`^goblin-runner:[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$`)
)

// goblinPinKeys: the keys config/goblin/IMAGE holds, in the order release.env gets them, each
// with the only form its value may have.
var goblinPinKeys = []struct {
	key string
	re  *regexp.Regexp
}{
	{"GOBLIN_VENDORED_COMMIT", goblinCommitRe},
	{"GOBLIN_CONTROL_IMAGE", goblinControlRe},
	{"GOBLIN_RUNNER_IMAGE", goblinRunnerRe},
}

// parseGoblinImage reads config/goblin/IMAGE strictly: lines are empty, a comment ('#' first), or
// KEY=VALUE with KEY one of the three pins, each exactly once, VALUE in its form (no space, quote
// or trailing comment). Anything else (a CR, a NUL, another key, a duplicate, a missing pin) is an
// error. It returns the three pins as release.env pairs.
func parseGoblinImage(b []byte) ([][2]string, error) {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("update: bundle %s: %s", goblinImageRel, fmt.Sprintf(format, a...))
	}
	if len(b) > maxGoblinImageBytes {
		return nil, bad("larger than %d bytes", maxGoblinImageBytes)
	}
	if strings.ContainsAny(string(b), "\x00\r") {
		return nil, bad("holds a NUL or CR byte")
	}
	got := map[string]string{}
	for i, line := range strings.Split(string(b), "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			return nil, bad("line %d is not KEY=VALUE", i+1)
		}
		var re *regexp.Regexp
		for _, p := range goblinPinKeys {
			if p.key == k {
				re = p.re
			}
		}
		if re == nil {
			return nil, bad("line %d: unknown key %q", i+1, k)
		}
		if _, dup := got[k]; dup {
			return nil, bad("line %d: %s set twice", i+1, k)
		}
		if !re.MatchString(v) {
			return nil, bad("line %d: %s=%q is not of the form %s", i+1, k, v, re.String())
		}
		got[k] = v
	}
	out := make([][2]string, 0, len(goblinPinKeys))
	for _, p := range goblinPinKeys {
		v, ok := got[p.key]
		if !ok {
			return nil, bad("%s missing", p.key)
		}
		out = append(out, [2]string{p.key, v})
	}
	return out, nil
}

// bundleGoblinPins reads and parses config/goblin/IMAGE from dir (the bundle, or the staged copy
// of its members): it must be in config_paths and a signed member whose digest the bytes read
// match (no symlink followed, size-capped).
func bundleGoblinPins(dir string, m *Manifest) ([][2]string, error) {
	listed := false
	for _, rel := range m.ConfigPaths {
		if path.Clean(strings.TrimSpace(rel)) == goblinImageRel {
			listed = true
		}
	}
	member := path.Join("config", goblinImageRel)
	want, signed := m.Members[member]
	if !listed || !signed {
		return nil, fmt.Errorf("update: bundle has no %s (config_paths and members): it does not carry the Goblin image pins; refuse", goblinImageRel)
	}
	f, err := openUntrustedUnder(dir, member)
	if err != nil {
		return nil, fmt.Errorf("update: bundle %s: %w", goblinImageRel, err)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxGoblinImageBytes+1))
	if err != nil {
		return nil, fmt.Errorf("update: bundle %s: %w", goblinImageRel, err)
	}
	sum := sha256.Sum256(b)
	if !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimPrefix(strings.TrimSpace(want), "sha256:")) {
		return nil, fmt.Errorf("update: bundle %s: digest mismatch", goblinImageRel)
	}
	return parseGoblinImage(b)
}
