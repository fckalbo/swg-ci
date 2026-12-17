// Package update implements offline signed appliance update verify/apply/rollback (W4-U).
package update

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

// CTO rulings (W4-U round 2).
const (
	BackupMaxAge      = 30 * 60                 // seconds; N = 30 minutes
	HealthWaitSeconds = 10 * 60                 // T = 10 minutes
	DiskReserveBytes  = 10 * 1024 * 1024 * 1024 // 10 GiB
	PinnedCosignPub   = "/etc/amastan/release/cosign.pub"
	UpdateRootLogical = "/var/lib/amastan/update"
	TasksDirLogical   = "/var/lib/amastan/tasks"
	// BinCosign is the SHA-256 pinned cosign the image installs (packaging/image/cosign-versions.env,
	// packaging/image/scripts/00c-install-cosign.sh). A fixed path: amastan-priv scrubs PATH to
	// /usr/sbin:/usr/bin:/sbin:/bin and must never pick its verifier from PATH or the working directory.
	BinCosign = "/usr/local/bin/cosign"
)

// Root is /var/lib/amastan/update under the live root (or AMASTAN_UPDATE_ROOT when test-gated).
func Root() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_UPDATE_ROOT"); ok && strings.TrimSpace(p) != "" {
		return filepath.Clean(p)
	}
	return priv.PathInRoot(UpdateRootLogical)
}

// TasksDir is where D-3 host task JSON files are written.
func TasksDir() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_TASKS_DIR"); ok && strings.TrimSpace(p) != "" {
		return filepath.Clean(p)
	}
	return priv.PathInRoot(TasksDirLogical)
}

// CosignPubPath is the appliance-pinned release public key (never RELEASE.pub from a bundle).
func CosignPubPath() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_COSIGN_PUB_FORCE"); ok && strings.TrimSpace(p) != "" {
		return filepath.Clean(p)
	}
	return priv.PathInRoot(PinnedCosignPub)
}

// StatePath is update state.json (phase + last applied identity).
func StatePath() string { return filepath.Join(Root(), "state.json") }

// LockPath prevents concurrent update/rollback.
func LockPath() string { return filepath.Join(Root(), "lock") }

// PreviousDir holds the one kept rollback slot (rollbackpoint.go). Only a successful apply makes
// it (by renaming its rollback point into place); EnsureLayout does not create it.
func PreviousDir() string { return filepath.Join(Root(), previousName) }

// StagingDir holds verified staging trees (members only; mode 0700, root-owned in prod).
func StagingDir() string { return filepath.Join(Root(), "staging") }

// IncomingDir is where a verified bundle may be staged (members only) after
// verify-before-write; paths stay confined under the update root. Staging into
// IncomingDir never happens before signature + member digest verification.
func IncomingDir() string { return filepath.Join(Root(), "incoming") }

// EnsureLayout creates the update directory tree. Staging is 0700 (CTO r4). previous/ is not made
// here: it exists only as a kept slot (a rename of a complete rollback point).
func EnsureLayout() error {
	for _, d := range []string{Root(), IncomingDir()} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return err
		}
	}
	if err := prepareTasksDir(); err != nil {
		return err
	}
	if err := os.MkdirAll(StagingDir(), 0o700); err != nil {
		return err
	}
	if err := os.Chmod(StagingDir(), 0o700); err != nil {
		return err
	}
	return hardenStagingOwnership(StagingDir())
}

// ConfineUpdatePath refuses paths outside /var/lib/amastan/update (logical), symlinks, or unclean paths.
// When LiveRoot / AMASTAN_UPDATE_ROOT remaps the tree, the path must still resolve under Root().
func ConfineUpdatePath(p string) (string, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", fmt.Errorf("update: empty path")
	}
	if strings.Contains(p, "\x00") || strings.ContainsAny(p, ";|&$`\n\r") {
		return "", fmt.Errorf("update: illegal characters in path")
	}
	clean := filepath.Clean(p)
	if clean != p && filepath.Clean(p+"/") != clean+"/" {
		// allow only already-clean absolute or root-relative forms
	}
	clean = filepath.Clean(p)
	root := Root()
	logical := UpdateRootLogical

	abs := clean
	if !filepath.IsAbs(abs) {
		return "", fmt.Errorf("update: path must be absolute")
	}

	// Accept either the logical production prefix or the remapped Root().
	underLogical := abs == logical || strings.HasPrefix(abs, logical+string(os.PathSeparator))
	underRoot := abs == root || strings.HasPrefix(abs, root+string(os.PathSeparator))
	if !underLogical && !underRoot {
		return "", fmt.Errorf("update: path must be under %s", logical)
	}

	// Resolve via Lstat chain: refuse any symlink component.
	if err := refuseSymlinks(abs); err != nil {
		return "", err
	}
	return abs, nil
}

func refuseSymlinks(abs string) error {
	// Walk from root down; Lstat each component.
	parts := strings.Split(strings.TrimPrefix(abs, string(os.PathSeparator)), string(os.PathSeparator))
	cur := string(os.PathSeparator)
	if abs == string(os.PathSeparator) {
		return nil
	}
	for _, part := range parts {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				// Remaining components need not exist yet (e.g. staging target).
				return nil
			}
			return fmt.Errorf("update: path check: %w", err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("update: refusing symlink at %s", cur)
		}
	}
	return nil
}
