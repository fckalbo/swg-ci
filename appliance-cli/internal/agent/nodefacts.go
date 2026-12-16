package agent

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// GET /v1/node-facts answers System › Health "Node facts" (W4-OBS D05/C03). The shape is the
// one sidecar/app/metrics_api.py collect_node_facts and collect_stack_readiness read (and the
// lab host-agent's swg_host_agent/node_facts.py serves): disk_encryption {state, detail},
// clock_sync {synchronised, source, state}, images {images_loaded, images_total, state} and
// product_version_file. Every fact is read-only. A fact that cannot be read is "not_known",
// never a guess: no "off" from a failed probe, no "0 of n" when Docker cannot be asked.

// Fact states shared with the sidecar and the Admin UI (HealthPage.jsx).
const (
	FactNotKnown      = "not_known"
	FactKnown         = "known"
	EncryptionFactOn  = "on"
	EncryptionFactOff = "off"
)

// EncryptionFact is node_facts.disk_encryption.
type EncryptionFact struct {
	State  string  `json:"state"`
	Detail *string `json:"detail"`
}

// ClockFact is node_facts.clock_sync.
type ClockFact struct {
	Synchronised *bool   `json:"synchronised"`
	Source       *string `json:"source"`
	State        string  `json:"state"`
}

// ImagesFact is the images loaded n of m (never a bare percentage).
type ImagesFact struct {
	ImagesLoaded *int   `json:"images_loaded"`
	ImagesTotal  *int   `json:"images_total"`
	State        string `json:"state"`
}

// NodeFacts is the GET /v1/node-facts body.
type NodeFacts struct {
	DiskEncryption     EncryptionFact `json:"disk_encryption"`
	ClockSync          ClockFact      `json:"clock_sync"`
	Images             ImagesFact     `json:"images"`
	ProductVersionFile *string        `json:"product_version_file"`
}

// The agent runs as root: helpers by absolute path, never a PATH lookup (Ubuntu 24.04 locations).
const (
	binDocker      = "/usr/bin/docker"
	binTimedatectl = "/usr/bin/timedatectl"
)

func (s *Server) nodeFacts(w http.ResponseWriter, _ *http.Request) {
	if s.cfg.NodeFacts == nil {
		writeDetail(w, http.StatusServiceUnavailable, "node facts unavailable")
		return
	}
	writeJSON(w, http.StatusOK, s.cfg.NodeFacts())
}

func strp(s string) *string { return &s }

// EncryptionFromProbe maps the live root probe and the enrolment record to the Health fact.
//
//   - rootErr is diskencrypt.RootSourceDevice's error: nil means / sits on dm-crypt,
//     ErrRootNotEncrypted means a successful probe found no crypt layer, anything else is a
//     probe failure (not known, never "off").
//   - On an encrypted root, "on" needs the enrolment record finalized (finalizedErr == nil,
//     diskencrypt.RequireEnrolmentFinalized): until then the factory key of the image may still
//     open the disk, so the protection is reported "off" with the reason, not "on".
//   - A record that cannot be read is not known.
func EncryptionFromProbe(rootErr error, st diskencrypt.State, loadErr, finalizedErr error) EncryptionFact {
	switch {
	case errors.Is(rootErr, diskencrypt.ErrRootNotEncrypted):
		return EncryptionFact{State: EncryptionFactOff, Detail: strp("root filesystem is not encrypted")}
	case rootErr != nil:
		return EncryptionFact{State: FactNotKnown, Detail: strp("encryption probe failed")}
	case loadErr != nil:
		return EncryptionFact{State: FactNotKnown, Detail: strp("enrolment record unreadable")}
	case finalizedErr != nil:
		return EncryptionFact{State: EncryptionFactOff, Detail: strp("enrolment not finalized: factory key may still open the disk")}
	}
	unlock := strings.TrimSpace(st.UnlockMethod)
	if unlock == "" {
		// Same fallback as diskencrypt.FromStateRoot, without its live probes.
		switch st.TPM {
		case "present":
			unlock = "tpm"
		case "absent":
			unlock = "manual-passphrase"
		default:
			return EncryptionFact{State: EncryptionFactOn, Detail: nil}
		}
	}
	return EncryptionFact{State: EncryptionFactOn, Detail: strp(unlock)}
}

// ReadDiskEncryption reads the live root and the enrolment record under root ("" = live host).
func ReadDiskEncryption(root string, rootDevice func() (string, error)) EncryptionFact {
	if rootDevice == nil {
		return EncryptionFact{State: FactNotKnown, Detail: strp("encryption probe failed")}
	}
	_, rootErr := rootDevice()
	if rootErr != nil {
		return EncryptionFromProbe(rootErr, diskencrypt.State{}, nil, nil)
	}
	st, loadErr := diskencrypt.LoadState(root)
	if loadErr != nil {
		return EncryptionFromProbe(nil, st, loadErr, nil)
	}
	return EncryptionFromProbe(nil, st, nil, diskencrypt.RequireEnrolmentFinalized(root))
}

// ParseClockSync reads `timedatectl show -p NTPSynchronized -p NTP --value` (one value per line,
// NTPSynchronized first). A failed run or an unexpected answer is not known.
func ParseClockSync(out []byte, err error) ClockFact {
	if err != nil {
		return ClockFact{State: FactNotKnown}
	}
	var lines []string
	for _, ln := range strings.Split(string(out), "\n") {
		if ln = strings.TrimSpace(ln); ln != "" {
			lines = append(lines, strings.ToLower(ln))
		}
	}
	if len(lines) != 2 {
		return ClockFact{State: FactNotKnown}
	}
	syncRaw, ntpRaw := lines[0], lines[1]
	if (syncRaw != "yes" && syncRaw != "no") || (ntpRaw != "yes" && ntpRaw != "no") {
		return ClockFact{State: FactNotKnown}
	}
	synced := syncRaw == "yes"
	fact := ClockFact{Synchronised: &synced, State: FactKnown}
	switch {
	case ntpRaw == "yes":
		fact.Source = strp("NTP")
	case synced:
		fact.Source = strp("local")
	}
	return fact
}

// ImagePresence answers whether one image is in the Docker store: (true|false, nil) when
// Docker answered, a non-nil error when it could not be asked.
type ImagePresence func(ref string) (bool, error)

// ReadImagesLoaded counts the preloaded-image manifest's images present in Docker. No manifest,
// a malformed one, or a Docker that cannot be asked is not known: never "0 of n".
func ReadImagesLoaded(manifestPath string, present ImagePresence) ImagesFact {
	unknown := ImagesFact{State: FactNotKnown}
	if present == nil {
		return unknown
	}
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return unknown
	}
	var doc struct {
		Images []struct {
			Image string `json:"image"`
		} `json:"images"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || len(doc.Images) == 0 {
		return unknown
	}
	loaded := 0
	for _, row := range doc.Images {
		ref := strings.TrimSpace(row.Image)
		if ref == "" {
			return unknown
		}
		ok, err := present(ref)
		if err != nil {
			return unknown
		}
		if ok {
			loaded++
		}
	}
	total := len(doc.Images)
	return ImagesFact{ImagesLoaded: &loaded, ImagesTotal: &total, State: FactKnown}
}

// dockerImageInspectArgs ends the options with "--" so a manifest ref that starts with "-"
// is read as an image name, never as a docker flag.
func dockerImageInspectArgs(ref string) []string {
	return []string{"image", "inspect", "--format", "{{.Id}}", "--", ref}
}

// DockerImagePresent asks `docker image inspect` (5 s). "No such image/object" is a real
// answer (false); any other failure (daemon down, permission, timeout) is an error.
func DockerImagePresent(ref string) (bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(ctx, binDocker, dockerImageInspectArgs(ref)...) //nolint:gosec // fixed absolute path; ref from the root-owned manifest, no shell
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		msg := strings.ToLower(stderr.String())
		if errors.As(err, &exitErr) && ctx.Err() == nil &&
			(strings.Contains(msg, "no such image") || strings.Contains(msg, "no such object")) {
			return false, nil
		}
		return false, err
	}
	return true, nil
}

// ReadProductVersion returns AMASTAN_PRODUCT_IMAGE_TAG from release.env, or nil.
func ReadProductVersion(path string) *string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.TrimSpace(k) != "AMASTAN_PRODUCT_IMAGE_TAG" {
			continue
		}
		if v = strings.Trim(strings.TrimSpace(v), `'"`); v != "" {
			return &v
		}
		return nil
	}
	return nil
}

// HostNodeFacts reads the facts on the live appliance. Each probe is independent: one that
// fails leaves only its own fact not known.
type HostNodeFacts struct {
	DiskRoot       string                 // diskencrypt state root ("" = live host)
	RootDevice     func() (string, error) // diskencrypt.RootSourceDevice
	Timedatectl    func() ([]byte, error)
	ManifestPath   string
	ImagePresent   ImagePresence
	ReleaseEnvPath string
	MaxAge         time.Duration // cache: Health asks twice per page load
	Now            func() time.Time

	mu     sync.Mutex
	cached *NodeFacts
	at     time.Time
}

// Default host paths.
const (
	DefaultImagesManifest = "/var/lib/amastan/preloaded-images-manifest.json"
	DefaultReleaseEnv     = "/etc/amastan/release.env"
)

var timedatectlArgs = []string{"show", "-p", "NTPSynchronized", "-p", "NTP", "--value"}

// RunTimedatectl runs the read-only clock query (3 s).
func RunTimedatectl() ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return exec.CommandContext(ctx, binTimedatectl, timedatectlArgs...).Output() //nolint:gosec // fixed absolute path
}

// Collect returns the facts, from the cache when younger than MaxAge.
func (h *HostNodeFacts) Collect() NodeFacts {
	now := time.Now
	if h.Now != nil {
		now = h.Now
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	t := now()
	if h.cached != nil && h.MaxAge > 0 && t.Sub(h.at) < h.MaxAge && !t.Before(h.at) {
		return *h.cached
	}
	facts := NodeFacts{
		DiskEncryption:     ReadDiskEncryption(h.DiskRoot, h.RootDevice),
		Images:             ReadImagesLoaded(h.ManifestPath, h.ImagePresent),
		ProductVersionFile: ReadProductVersion(h.ReleaseEnvPath),
	}
	if h.Timedatectl != nil {
		facts.ClockSync = ParseClockSync(h.Timedatectl())
	} else {
		facts.ClockSync = ClockFact{State: FactNotKnown}
	}
	h.cached, h.at = &facts, t
	return facts
}
