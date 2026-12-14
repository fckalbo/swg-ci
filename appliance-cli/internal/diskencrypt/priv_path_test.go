package diskencrypt

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// RepoRoot finds the swg-project repo root from appliance-cli tests.
func findRepoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "packaging", "image", "scripts", "015-build-amastan-cli.sh")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("repo root not found")
		}
		dir = parent
	}
}

func TestDefaultPrivBinMatchesImageInstallScript(t *testing.T) {
	root := findRepoRoot(t)
	script := filepath.Join(root, "packaging", "image", "scripts", "015-build-amastan-cli.sh")
	data, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	re := regexp.MustCompile(`install -m 0755 "\$BIN/amastan-priv" (\S+)`)
	m := re.FindSubmatch(data)
	if len(m) < 2 {
		t.Fatal("install line for amastan-priv not found in 015-build-amastan-cli.sh")
	}
	got := string(m[1])
	if strings.TrimSpace(got) != DefaultPrivBin {
		t.Fatalf("image installs %q but DefaultPrivBin is %q", got, DefaultPrivBin)
	}
}
