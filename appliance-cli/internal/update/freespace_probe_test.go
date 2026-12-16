package update

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The Docker data root comes from `/usr/bin/docker info` (test seam AMASTAN_DOCKER_BIN only) and must
// be a real directory; anything else refuses.
func TestDockerRootProbe(t *testing.T) {
	root := probeRoot(t)
	dir := filepath.Join(root, "var/lib/docker")
	if err := os.MkdirAll(dir, 0o710); err != nil {
		t.Fatal(err)
	}
	argsFile := fakeDocker(t, dir, 0)
	got, err := DefaultDeps().DockerRoot()
	if err != nil || got != dir {
		t.Fatalf("docker root %q err=%v, want %q", got, err, dir)
	}
	if args := readArgs(t, argsFile); args != "info --format {{.DockerRootDir}}" {
		t.Fatalf("docker argv %q", args)
	}

	link := filepath.Join(root, "docker-link")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ name, out, want string }{
		{"relative", "var/lib/docker", "unusable Docker root dir"},
		{"unclean", dir + "/../docker", "unusable Docker root dir"},
		{"empty", "", "unusable Docker root dir"},
		{"missing", filepath.Join(root, "nope"), "no such file"},
		{"symlink", link, "not a directory"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeDocker(t, tc.out, 0)
			if got, err := DefaultDeps().DockerRoot(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %q err=%v, want error %q", got, err, tc.want)
			}
		})
	}
	t.Run("daemon down", func(t *testing.T) {
		fakeDocker(t, "", 1)
		if _, err := DefaultDeps().DockerRoot(); err == nil || !strings.Contains(err.Error(), "docker info") {
			t.Fatalf("daemon down: %v", err)
		}
	})
}

// The production probes measure the filesystem of the given path and tell two filesystems apart.
func TestFilesystemProbes(t *testing.T) {
	d := DefaultDeps()
	dir := t.TempDir()
	free, err := d.FreeBytes(dir)
	if err != nil || free == 0 {
		t.Fatalf("free=%d err=%v", free, err)
	}
	a, err := d.FilesystemID(dir)
	if err != nil {
		t.Fatal(err)
	}
	b, err := d.FilesystemID(filepath.Join(dir, "."))
	if err != nil || a != b {
		t.Fatalf("same dir ids %d %d err=%v", a, b, err)
	}
	if _, err := d.FreeBytes(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("statfs of a missing path must fail")
	}
	if _, err := d.FilesystemID(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("stat of a missing path must fail")
	}
	if p, err := nearestExisting(filepath.Join(dir, "update", "not", "yet")); err != nil || p != dir {
		t.Fatalf("nearest existing %q err=%v, want %q", p, err, dir)
	}
}
