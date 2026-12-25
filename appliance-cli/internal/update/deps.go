package update

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/edition"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// Deps holds injectable host/side effects. Production uses DefaultDeps().
// Tests set fields on a copy — never product env switches (rule 9).
type Deps struct {
	FreeBytes        func(path string) (uint64, error) // free bytes on the filesystem holding path
	FilesystemID     func(path string) (uint64, error) // device of the filesystem holding path
	DockerRoot       func() (string, error)            // Docker data root (images, volumes, logs)
	CosignVerify     func(keyPath, artifactPath, sigPath string) error
	EdgeReady        func() (bool, error)
	LatestBackupAt   func() (time.Time, bool, error) // ok=false → no backup
	CAOK             func() (bool, string)
	LicenceOK        func() (bool, string)
	HAPeerOK         func() (bool, string) // true when N/A or peer healthy
	InstalledEdition func() (string, error)
	InstalledVersion func() (string, error)
	DockerLoad       func(imageTar string) error
	StackRestart     func() error
	// UnitsChanged (W9 item 7 round 2, Q-UNITS): the host units the last StackRestart's refresh
	// installed with new bytes. None of them is restarted there: each applies at its next start or
	// the next reboot (apply lists them in its result). nil: none reported.
	UnitsChanged func() []UnitChange
	// Notes (W9 item 7 rebase round, B): what the last StackRestart's refresh has to tell the
	// operator, by name (the update result's "notes"), e.g. "sshd_hardening_not_included": the box's
	// sshd_config does not include sshd_config.d, so sshd does not read the hardening drop-in.
	// nil: none.
	Notes func() []string
	Now   func() time.Time
	After func(d time.Duration) <-chan time.Time
	// DirectoryFromMgmt (W9-4): the directory probe run from the path Keycloak has after the
	// update (management egress). Warns only (PreCheckWarnings); nil means "could not be checked".
	DirectoryFromMgmt func() (DirectoryProbe, error)
}

// When a changed unit applies (UnitChange.Applies).
const (
	UnitAppliesNow               = "now"                  // the update restarts it (the stack, the host firewall)
	UnitAppliesNextStartOrReboot = "next_start_or_reboot" // its next start, or the next reboot
)

// UnitChange is one host unit (a unit file or a drop-in) an update installed with new bytes.
type UnitChange struct {
	Unit    string `json:"unit"`    // the unit file, or "<unit>.d/<drop-in>" (a drop-in template: its file name)
	Path    string `json:"path"`    // where it was installed
	Applies string `json:"applies"` // UnitAppliesNow | UnitAppliesNextStartOrReboot
}

// DirectoryProbe is the result of the directory probe from the management address (W9-4 §7.1):
// Applicable is false when no company directory is connected (or single sign-on is off).
type DirectoryProbe struct {
	Applicable bool
	Reachable  bool
	MgmtIP     string
	Unreached  []string // host:port that did not answer
}

// DefaultDeps returns production wiring for every SharedPreCheck probe.
// Probes that cannot run refuse via PreCheck (fail closed) — never nil.
func DefaultDeps() Deps {
	return Deps{
		FreeBytes:    freeBytesStatfs,
		FilesystemID: filesystemIDStat,
		DockerRoot:   probeDockerRoot,
		CosignVerify: func(keyPath, artifactPath, sigPath string) error {
			return cosignVerifyBlob(BinCosign, keyPath, artifactPath, sigPath)
		},
		EdgeReady:        localhostEdgeReady,
		LatestBackupAt:   probeLatestBackupAt,
		CAOK:             probeCAOK,
		LicenceOK:        probeLicenceOK,
		HAPeerOK:         probeHAPeerOK,
		InstalledEdition: installedEdition,
		InstalledVersion: installedReleaseVersion,
		DockerLoad:       dockerLoadTar,
		StackRestart:     func() error { return fmt.Errorf("update: stack restart requires amastan-priv") },
		Now:              time.Now,
		After:            time.After,
		// W9-4: warns only (PreCheckWarnings); a probe that cannot run is the "could not check" warning.
		DirectoryFromMgmt: probeDirectoryFromMgmt,
	}
}

// cosignVerifyBlob checks an offline key-based signature with the cosign binary at bin.
//
// bin is an absolute path (production: BinCosign, the SHA-256 pinned cosign the image installs).
// The verifier is never looked up on PATH or relative to the working directory: amastan-priv runs as
// root with the caller's working directory, so a verify script found there would let whoever controls
// that directory decide the signature check (and run as root). A missing cosign refuses the bundle.
func cosignVerifyBlob(bin, keyPath, artifactPath, sigPath string) error {
	if !filepath.IsAbs(bin) {
		return fmt.Errorf("update: cosign path must be absolute (got %q); refusing", bin)
	}
	if st, err := os.Stat(bin); err != nil || !st.Mode().IsRegular() {
		return fmt.Errorf("update: cosign missing at %s (the image installs the pinned cosign); refusing", bin)
	}
	cmd := exec.Command(bin, "verify-blob", "--key", keyPath, "--signature", sigPath, "--insecure-ignore-tlog=true", artifactPath) //nolint:gosec // fixed absolute path; arguments are paths, not shell
	cmd.Env = cosignEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("update: cosign verify failed: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// cosignEnv is the whole environment cosign gets: no inherited COSIGN_* / SIGSTORE_* / TUF_* settings.
func cosignEnv() []string {
	home := os.Getenv("HOME")
	if home == "" || !filepath.IsAbs(home) {
		home = "/"
	}
	return []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8", "HOME=" + home}
}

func installedEdition() (string, error) {
	ed, ok := edition.Read()
	if !ok || ed == "" {
		return "", fmt.Errorf("update: edition file missing")
	}
	return string(ed), nil
}

func installedReleaseVersion() (string, error) {
	vars, err := stackenv.LoadReleaseEnv()
	if err != nil {
		return "", err
	}
	return releaseVersionFromEnv(vars)
}

// releaseVersionFromEnv is the release version a release.env records: AMASTAN_RELEASE_VERSION, or
// the image tag when the tag itself has the release version shape.
func releaseVersionFromEnv(vars map[string]string) (string, error) {
	if v := strings.TrimSpace(vars["AMASTAN_RELEASE_VERSION"]); v != "" {
		return v, nil
	}
	// Fall back only when the tag itself is a release version shape.
	tag := strings.TrimSpace(vars["AMASTAN_PRODUCT_IMAGE_TAG"])
	if tag == "" {
		return "", fmt.Errorf("update: no AMASTAN_RELEASE_VERSION or AMASTAN_PRODUCT_IMAGE_TAG")
	}
	if _, err := parseReleaseVersion(tag); err == nil {
		return tag, nil
	}
	return "", fmt.Errorf("update: AMASTAN_RELEASE_VERSION missing (tag %q is not a release version)", tag)
}

// RequireInstalledVersion returns the installed release version or a refusal.
// Empty / unreadable installed versions must never skip the downgrade gate.
func RequireInstalledVersion(deps Deps) (string, error) {
	if deps.InstalledVersion == nil {
		return "", fmt.Errorf("update: installed version probe not configured")
	}
	v, err := deps.InstalledVersion()
	if err != nil {
		return "", fmt.Errorf("update: installed version unreadable: %w", err)
	}
	v = strings.TrimSpace(v)
	if v == "" {
		return "", fmt.Errorf("update: installed version empty; refuse apply/verify")
	}
	if _, err := parseReleaseVersion(v); err != nil {
		return "", fmt.Errorf("update: installed version unparseable %q: %w", v, err)
	}
	return v, nil
}

func dockerLoadTar(imageTar string) error {
	cmd := exec.Command(dockerBin(), "load", "-i", imageTar) //nolint:gosec // fixed absolute path (test seam: AMASTAN_DOCKER_BIN)
	cmd.Env = priv.CleanExecEnv()
	cmd.Dir = "/"
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("docker load: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
