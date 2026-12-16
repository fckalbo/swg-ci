package update_test

// W4-U free-space model on the Wave 4b disk layout (packaging/image/http/user-data): the update root
// (/var/lib/amastan/update) is on the fixed /var volume, images load into the Docker volume
// (/var/lib/docker on vg0-docker, which also holds the containerd store). Each is checked on its own.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
)

const (
	gib = uint64(1024 * 1024 * 1024)
	// proof33 Lite run 4: the free space the pre-check measured on the fresh appliance.
	liteUpdateVolumeFree = uint64(7277539328)
	// proof33 Lite run 4: vg0-docker is 118627500032 bytes; most of it is free after install.
	liteDockerVolumeFree = uint64(100) * gib
)

// volumes wires deps for two filesystems: dockerRoot on one, everything else on the other.
// measured records every path the free-space probe was asked about.
func volumes(t *testing.T, deps *update.Deps, updFree, dockerFree uint64) (dockerRoot string, measured *[]string) {
	t.Helper()
	dockerRoot = t.TempDir()
	seen := []string{}
	measured = &seen
	deps.DockerRoot = func() (string, error) { return dockerRoot, nil }
	deps.FreeBytes = func(path string) (uint64, error) {
		seen = append(seen, path)
		if path == dockerRoot {
			return dockerFree, nil
		}
		return updFree, nil
	}
	deps.FilesystemID = func(path string) (uint64, error) {
		if path == dockerRoot {
			return 2, nil
		}
		return 1, nil
	}
	return dockerRoot, measured
}

// writeSizeManifest writes an unsigned manifest.json with size_bytes only: PrecheckFreeSpace reads
// it before any signature check.
func writeSizeManifest(t *testing.T, size uint64) string {
	t.Helper()
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "manifest.json"), fmt.Sprintf(`{"size_bytes": %d}`, size))
	return dir
}

func stagingEntries(t *testing.T) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(update.StagingDir())
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return entries
}

// 1. The proof33 Lite numbers (update volume 7.3G free, Docker volume large) pass the pre-check and
// the update applies. On e4a4a349 the whole need sat on "/" and this refused forever.
func TestFreeSpaceLiteLayoutPasses(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
	dockerRoot, measured := volumes(t, &deps, liteUpdateVolumeFree, liteDockerVolumeFree)

	if err := update.PrecheckFreeSpace(bundle, deps); err != nil {
		t.Fatalf("Lite layout pre-check refused: %v", err)
	}
	vr, err := update.VerifyBundle(bundle, deps, "1.0.0")
	if err != nil {
		t.Fatal(err)
	}
	if err := update.SharedPreCheck(vr.Manifest, deps); err != nil {
		t.Fatalf("Lite layout shared pre-check refused: %v", err)
	}
	loaded := 0
	deps.DockerLoad = func(string) error { loaded++; return nil }
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err != nil || task.State != "done" {
		t.Fatalf("Lite layout apply: err=%v task=%+v", err, task)
	}
	if loaded != 1 {
		t.Fatalf("loaded=%d", loaded)
	}
	// The probe measured the update root and the Docker data root, never "/".
	sawUpd, sawDocker := false, false
	for _, p := range *measured {
		switch p {
		case update.Root():
			sawUpd = true
		case dockerRoot:
			sawDocker = true
		case "/":
			t.Fatalf("free space measured on / instead of the update root: %v", *measured)
		}
	}
	if !sawUpd || !sawDocker {
		t.Fatalf("measured %v, want the update root %s and the Docker root %s", *measured, update.Root(), dockerRoot)
	}
}

// 2. A Docker volume without room for the images plus the 10 GiB reserve refuses before any write.
func TestFreeSpaceDockerVolumeTooFullRefuses(t *testing.T) {
	root := testRoot(t)
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps := baseDeps(t)
	dockerFree := uint64(update.DiskReserveBytes) // the reserve alone: no room for the images
	dockerRoot, _ := volumes(t, &deps, liteUpdateVolumeFree, dockerFree)
	loaded := 0
	deps.DockerLoad = func(string) error { loaded++; return nil }

	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil || task == nil || task.State != "failed" {
		t.Fatalf("want refuse: err=%v task=%+v", err, task)
	}
	for _, want := range []string{"Docker volume", dockerRoot, fmt.Sprintf("have %d", dockerFree), fmt.Sprintf("reserve %d", update.DiskReserveBytes)} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal %q does not name %q", err, want)
		}
	}
	if loaded != 0 || len(stagingEntries(t)) != 0 {
		t.Fatalf("writes after refuse: loaded=%d staging=%v", loaded, stagingEntries(t))
	}

	// Same through the signed manifest (SharedPreCheck), with a 1 GiB bundle: 2 GiB + 10 GiB > 11 GiB.
	deps = baseDeps(t)
	_, _ = volumes(t, &deps, liteUpdateVolumeFree, 11*gib)
	err = update.SharedPreCheck(&update.Manifest{SizeBytes: int64(gib), Edition: "lite"}, deps)
	if err == nil || !strings.Contains(err.Error(), "Docker volume") || !strings.Contains(err.Error(), fmt.Sprintf("need %d", 2*gib+uint64(update.DiskReserveBytes))) {
		t.Fatalf("1 GiB bundle on an 11 GiB-free Docker volume: %v", err)
	}
}

// 3. An update volume without room for two bundle copies plus the margin refuses, whatever the
// Docker volume has.
func TestFreeSpaceUpdateVolumeTooFullRefuses(t *testing.T) {
	root := testRoot(t)
	deps := baseDeps(t)
	_, _ = volumes(t, &deps, liteUpdateVolumeFree, 1000*gib)
	// 3 GiB bundle: two copies (6 GiB) + 2 GiB margin = 8 GiB > 7.3G free.
	err := update.PrecheckFreeSpace(writeSizeManifest(t, 3*gib), deps)
	want := fmt.Sprintf("insufficient free space on the update volume (%s): have %d need %d", update.Root(), liteUpdateVolumeFree, 6*gib+uint64(update.UpdateRootMarginBytes))
	if err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("got %v, want %q", err, want)
	}
	// 2 GiB bundle: 4 GiB + 2 GiB = 6 GiB fits in 7.3G.
	if err := update.PrecheckFreeSpace(writeSizeManifest(t, 2*gib), deps); err != nil {
		t.Fatalf("2 GiB bundle on 7.3G: %v", err)
	}

	// Apply of a signed bundle on an update volume below the margin: refused, nothing staged.
	keys := genKeys(t, t.TempDir())
	bundle := buildBundle(t, root, "lite", "1.1.0", keys, false)
	deps = baseDeps(t)
	_, _ = volumes(t, &deps, gib, 1000*gib)
	task, err := update.Apply(update.ApplyOptions{BundleDir: bundle, StartedBy: "test", Deps: deps})
	if err == nil || task == nil || task.State != "failed" || !strings.Contains(err.Error(), "update volume") {
		t.Fatalf("want update-volume refuse: err=%v task=%+v", err, task)
	}
	if len(stagingEntries(t)) != 0 {
		t.Fatalf("staging after refuse: %v", stagingEntries(t))
	}
}

// 4. A volume that cannot be measured refuses (fail closed), in the early check and in SharedPreCheck.
func TestFreeSpaceMeasurementErrorRefuses(t *testing.T) {
	_ = testRoot(t)
	boom := errors.New("statfs: input/output error")
	for _, tc := range []struct {
		name string
		mut  func(d *update.Deps, dockerRoot string)
		want string
	}{
		{"docker root unknown", func(d *update.Deps, _ string) {
			d.DockerRoot = func() (string, error) { return "", errors.New("docker info: daemon not running") }
		}, "cannot measure the Docker volume"},
		{"docker volume statfs", func(d *update.Deps, dockerRoot string) {
			free := d.FreeBytes
			d.FreeBytes = func(p string) (uint64, error) {
				if p == dockerRoot {
					return 0, boom
				}
				return free(p)
			}
		}, "cannot measure the Docker volume"},
		{"update volume statfs", func(d *update.Deps, dockerRoot string) {
			free := d.FreeBytes
			d.FreeBytes = func(p string) (uint64, error) {
				if p != dockerRoot {
					return 0, boom
				}
				return free(p)
			}
		}, "cannot measure the update volume"},
		{"filesystem id", func(d *update.Deps, _ string) {
			d.FilesystemID = func(string) (uint64, error) { return 0, boom }
		}, "cannot measure the update volume"},
		{"nil docker root probe", func(d *update.Deps, _ string) { d.DockerRoot = nil }, "free-space probe not configured"},
		{"nil filesystem probe", func(d *update.Deps, _ string) { d.FilesystemID = nil }, "free-space probe not configured"},
		{"nil free probe", func(d *update.Deps, _ string) { d.FreeBytes = nil }, "free-space probe not configured"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deps := baseDeps(t)
			dockerRoot, _ := volumes(t, &deps, liteUpdateVolumeFree, liteDockerVolumeFree)
			tc.mut(&deps, dockerRoot)
			if err := update.PrecheckFreeSpace(writeSizeManifest(t, 1024), deps); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("PrecheckFreeSpace: got %v, want %q", err, tc.want)
			}
			if err := update.SharedPreCheck(&update.Manifest{SizeBytes: 1024, Edition: "lite"}, deps); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("SharedPreCheck: got %v, want %q", err, tc.want)
			}
		})
	}
}

// 5. When the update root and the Docker data root share one filesystem, the needs add up there.
func TestFreeSpaceSharedVolumeAddsUp(t *testing.T) {
	_ = testRoot(t)
	deps := baseDeps(t)
	_, _ = volumes(t, &deps, 0, 0)
	free := uint64(0)
	deps.FreeBytes = func(string) (uint64, error) { return free, nil }
	deps.FilesystemID = func(string) (uint64, error) { return 7, nil }
	bundle := writeSizeManifest(t, gib)
	need := 4*gib + uint64(update.DiskReserveBytes) // two copies + loaded images + reserve
	free = need - 1
	err := update.PrecheckFreeSpace(bundle, deps)
	if err == nil || !strings.Contains(err.Error(), "shared by the update root and the Docker data root") || !strings.Contains(err.Error(), fmt.Sprintf("need %d", need)) {
		t.Fatalf("shared volume one byte short: %v", err)
	}
	free = need
	if err := update.PrecheckFreeSpace(bundle, deps); err != nil {
		t.Fatalf("shared volume exactly enough: %v", err)
	}
}

// 6. Out-of-range size_bytes refuses instead of wrapping around.
func TestFreeSpaceRefusesOutOfRangeSize(t *testing.T) {
	_ = testRoot(t)
	deps := baseDeps(t)
	_, _ = volumes(t, &deps, liteUpdateVolumeFree, liteDockerVolumeFree)
	for _, size := range []int64{-1, 1 << 62} {
		if err := update.SharedPreCheck(&update.Manifest{SizeBytes: size, Edition: "lite"}, deps); err == nil || !strings.Contains(err.Error(), "out of range") {
			t.Fatalf("size %d: %v", size, err)
		}
	}
}
