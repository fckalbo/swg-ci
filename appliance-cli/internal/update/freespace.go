package update

// Free-space model (W4-U, Wave 4b disk layout: packaging/image/http/user-data, 00-install-docker.sh).
//
// An update writes to two places, and each is checked on its own filesystem:
//
//   - The update root (/var/lib/amastan/update, on the fixed /var volume) holds the bundle bytes. The
//     CLI copies an outside bundle into incoming/ and apply then copies the signed members into
//     staging/<id>, so the worst case is two copies of size_bytes. It also keeps UpdateRootMarginBytes
//     free: the /var floor the image build guarantees (03-preload-images.sh: 2G).
//   - The Docker data root (/var/lib/docker, the vg0-docker volume that grows with the disk and also
//     holds the containerd image store) receives `docker load`: the image blobs plus their unpacked
//     snapshots, about two times the bundle bytes. The previous image set stays for rollback, so the
//     new set is pure growth. This volume also holds the named volumes (Mongo, Redis, MinIO, backups)
//     and the container logs of the running stack, so DiskReserveBytes (10 GiB) stays free here: an
//     update must never leave the live databases without room to write.
//
// When both paths are on one filesystem (a single-volume layout), the needs add up there.
// A volume that cannot be measured refuses the update (fail closed).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

// UpdateRootMarginBytes is the free space the update root's volume keeps after staging: the /var floor
// the image build checks (packaging/image/scripts/03-preload-images.sh, "/ and /var keep 2G each").
const UpdateRootMarginBytes = 2 * 1024 * 1024 * 1024 // 2 GiB

// maxBundleBytes bounds size_bytes so the sums below cannot overflow (1 PiB: far above any bundle).
const maxBundleBytes = 1 << 50

// PrecheckFreeSpace reads size_bytes from manifest (if readable) and refuses when the update root's
// volume or the Docker volume is too full for it. Does not verify signature. Must run before
// any copy under the update root.
func PrecheckFreeSpace(bundleDir string, deps Deps) error {
	return precheckFreeSpace(bundleDir, deps)
}

func precheckFreeSpace(bundleDir string, deps Deps) error {
	size := int64(0)
	raw, err := os.ReadFile(filepath.Join(bundleDir, "manifest.json"))
	if err == nil {
		var partial struct {
			SizeBytes int64 `json:"size_bytes"`
		}
		if json.Unmarshal(raw, &partial) == nil {
			size = partial.SizeBytes
		}
	}
	return checkFreeSpace(size, deps)
}

// checkFreeSpace applies the model above to a bundle of sizeBytes.
func checkFreeSpace(sizeBytes int64, deps Deps) error {
	refuse := func(format string, a ...any) error {
		return &RefuseError{Key: "update.refuseHealth", Msg: fmt.Sprintf(format, a...)}
	}
	if deps.FreeBytes == nil || deps.FilesystemID == nil || deps.DockerRoot == nil {
		return refuse("update: free-space probe not configured")
	}
	if sizeBytes < 0 || sizeBytes > maxBundleBytes {
		return refuse("update: bundle size_bytes %d is out of range", sizeBytes)
	}
	size := uint64(sizeBytes)

	updPath, err := nearestExisting(Root())
	if err != nil {
		return refuse("update: cannot measure the update volume (%s): %v", Root(), err)
	}
	updFree, err := deps.FreeBytes(updPath)
	if err != nil {
		return refuse("update: cannot measure the update volume (%s): %v", updPath, err)
	}
	updID, err := deps.FilesystemID(updPath)
	if err != nil {
		return refuse("update: cannot measure the update volume (%s): %v", updPath, err)
	}

	dockerPath, err := deps.DockerRoot()
	if err != nil {
		return refuse("update: cannot measure the Docker volume: %v", err)
	}
	dockerFree, err := deps.FreeBytes(dockerPath)
	if err != nil {
		return refuse("update: cannot measure the Docker volume (%s): %v", dockerPath, err)
	}
	dockerID, err := deps.FilesystemID(dockerPath)
	if err != nil {
		return refuse("update: cannot measure the Docker volume (%s): %v", dockerPath, err)
	}

	stageNeed := 2 * size // incoming/ copy + staging/<id> copy
	imageNeed := 2 * size // docker load: image blobs + unpacked snapshots
	if updID == dockerID {
		need := stageNeed + imageNeed + DiskReserveBytes
		if updFree < need {
			return refuse("update: insufficient free space on %s (shared by the update root and the Docker data root %s): have %d need %d (bundle copies %d + loaded images %d + reserve %d)",
				updPath, dockerPath, updFree, need, stageNeed, imageNeed, uint64(DiskReserveBytes))
		}
		return nil
	}
	if need := stageNeed + UpdateRootMarginBytes; updFree < need {
		return refuse("update: insufficient free space on the update volume (%s): have %d need %d (bundle copies %d + margin %d)",
			updPath, updFree, need, stageNeed, uint64(UpdateRootMarginBytes))
	}
	if need := imageNeed + DiskReserveBytes; dockerFree < need {
		return refuse("update: insufficient free space on the Docker volume (%s): have %d need %d (loaded images %d + reserve %d)",
			dockerPath, dockerFree, need, imageNeed, uint64(DiskReserveBytes))
	}
	return nil
}

// nearestExisting returns p or its nearest existing parent: the update root may not exist before the
// first update, and the pre-check must not create it. A parent directory lies on the same volume.
func nearestExisting(p string) (string, error) {
	p = filepath.Clean(p)
	if !filepath.IsAbs(p) {
		return "", fmt.Errorf("path %q is not absolute", p)
	}
	for {
		_, err := os.Stat(p)
		if err == nil {
			return p, nil
		}
		if !os.IsNotExist(err) {
			return "", err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return "", fmt.Errorf("no existing parent")
		}
		p = parent
	}
}

func freeBytesStatfs(path string) (uint64, error) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return 0, err
	}
	return st.Bavail * uint64(st.Bsize), nil
}

// filesystemIDStat is the device number of the filesystem that holds path.
func filesystemIDStat(path string) (uint64, error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0, err
	}
	return uint64(st.Dev), nil //nolint:unconvert // Dev is not uint64 on every architecture
}

// probeDockerRoot asks the Docker daemon for its data root with /usr/bin/docker (never PATH; test
// seam AMASTAN_DOCKER_BIN). On the appliance this is /var/lib/docker on vg0-docker. The answer must
// be a clean absolute path to a real directory (not a symlink). A daemon that does not answer refuses.
func probeDockerRoot() (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dockerProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, dockerBin(), "info", "--format", "{{.DockerRootDir}}") //nolint:gosec // fixed absolute path; constant arguments
	cmd.Env = priv.CleanExecEnv()
	cmd.Dir = "/"
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("docker info: %v: %s", err, strings.TrimSpace(stderr.String()))
	}
	dir := strings.TrimSpace(string(out))
	if dir == "" || strings.ContainsAny(dir, "\r\n") || !filepath.IsAbs(dir) || filepath.Clean(dir) != dir {
		return "", fmt.Errorf("docker info: unusable Docker root dir %q", dir)
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return "", fmt.Errorf("docker root dir %s: %w", dir, err)
	}
	if !st.IsDir() {
		return "", fmt.Errorf("docker root dir %s is not a directory", dir)
	}
	return dir, nil
}
