package buildinfo

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type marker struct{}

// The image build must stamp exactly this package's Version variable; a typo in
// the -X path links silently and the console shows "unavailable" again.
func TestImageBuildStampsThisVariable(t *testing.T) {
	script := filepath.Join("..", "..", "..", "scripts", "productization", "image", "build-qcow2.sh")
	body, err := os.ReadFile(script)
	if err != nil {
		t.Fatal(err)
	}
	want := "-X " + reflect.TypeOf(marker{}).PkgPath() + ".Version=${VERSION}"
	if !strings.Contains(string(body), want) {
		t.Fatalf("%s does not stamp %q", script, want)
	}
	if strings.Count(string(body), `-ldflags="$ldflags"`) < 2 {
		t.Fatalf("%s: amastan and amastan-priv must both be built with the version ldflags", script)
	}
}

func TestVersionFromImagePolicy(t *testing.T) {
	cases := map[string]string{
		"amastan_version=r1-rc14\n":                  "r1-rc14",
		"ssh_policy=none\namastan_version= 1.2.3 \n": "1.2.3",
		"amastan_version=unknown\n":                  "",
		"git_ref=abc\n":                              "",
		"":                                           "",
	}
	for body, want := range cases {
		if got := VersionFromImagePolicy([]byte(body)); got != want {
			t.Errorf("%q: got %q want %q", body, got, want)
		}
	}
}
