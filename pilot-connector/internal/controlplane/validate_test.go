package controlplane

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestValidateBaseURLRejects(t *testing.T) {
	cases := []string{
		"",
		"ftp://192.0.2.1:8010",
		"http://user:pass@192.0.2.1:8010",
		"http://:8010",
		"http://192.0.2.1:8080",
		"http://192.0.2.1:8010/extra",
		"http://192.0.2.1:8010?x=1",
		"not-a-url",
	}
	for _, raw := range cases {
		if _, err := ValidateBaseURL(raw); err == nil {
			t.Fatalf("expected reject for %q", raw)
		}
	}
}

func TestValidateBaseURLAccepts(t *testing.T) {
	got, err := ValidateBaseURL("https://192.0.2.9:8443/")
	if err != nil {
		t.Fatal(err)
	}
	if got != "https://192.0.2.9:8443" {
		t.Fatalf("got %s", got)
	}
}

func TestEqualBaseURLTrimsSlash(t *testing.T) {
	if !EqualBaseURL("http://192.0.2.1:8010/", "http://192.0.2.1:8010") {
		t.Fatal("expected equal")
	}
}

// F-002: a control_plane_url from desired state is https only; enrolment URLs stay http.
func TestValidateRetargetURL(t *testing.T) {
	got, err := ValidateRetargetURL("https://192.0.2.9:8443/")
	if err != nil || got != "https://192.0.2.9:8443" {
		t.Fatalf("https retarget refused: %q %v", got, err)
	}
	for _, raw := range []string{
		"http://192.0.2.9:8010",
		"HTTP://192.0.2.9:8443",
		"http://203.0.113.66",
		"https://192.0.2.9:8080",
		"",
	} {
		if _, err := ValidateRetargetURL(raw); err == nil {
			t.Fatalf("retarget accepted: %q", raw)
		}
	}
	if _, err := ValidateBaseURL("http://192.0.2.9:8010"); err != nil {
		t.Fatalf("the http enrolment URL must stay valid: %v", err)
	}
}

// Project lock: no lab address in product logic. Lab addresses (192.168.122.x) may appear in
// tests only; every other .go file of the agent module is checked.
func TestNoLabAddressInProductCode(t *testing.T) {
	lab := regexp.MustCompile(`192\.168\.122\.\d`)
	root := filepath.Join("..", "..")
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("module root not found from the test directory: %v", err)
	}
	checked := 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		checked++
		for i, line := range strings.Split(string(raw), "\n") {
			if lab.MatchString(line) {
				t.Errorf("%s:%d names a lab address: %s", path, i+1, strings.TrimSpace(line))
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if checked < 50 {
		t.Fatalf("only %d product .go files checked: the walk did not cover the module", checked)
	}
}
