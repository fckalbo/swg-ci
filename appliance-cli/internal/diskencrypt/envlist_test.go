package diskencrypt

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

func TestEmbeddedEnvListMatchesRepoFile(t *testing.T) {
	repo := filepath.Clean(filepath.Join("amastan-test-env-vars.list"))
	onDisk, err := os.ReadFile(repo)
	if err != nil {
		t.Fatal(err)
	}
	if string(EmbeddedTestEnvListBytes()) != strings.TrimSpace(string(onDisk)) {
		t.Fatal("embedded amastan-test-env-vars.list drifted from on-disk copy")
	}
}

func TestEveryAMASTANReadIsInTestEnvList(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	allow := map[string]struct{}{
		"INVOCATION_ID":                {},
		"AMASTAN_PRIV_INVOKED":         {},
		"AMASTAN_I_AM_A_DISPOSABLE_VM": {},
	}
	for _, v := range TestGatedEnvVars() {
		allow[v] = struct{}{}
	}
	goPatterns := []*regexp.Regexp{
		regexp.MustCompile(`os\.Getenv\("([^"]+)"\)`),
		regexp.MustCompile(`os\.LookupEnv\("([^"]+)"\)`),
		regexp.MustCompile(`ResolveTestEnv\("([^"]+)"\)`),
	}
	shellRe := regexp.MustCompile(`\$\{?AMASTAN_[A-Z0-9_]+\}?`)

	var missing []string
	checkKey := func(path, key string) {
		if !strings.HasPrefix(key, "AMASTAN_") {
			return
		}
		if _, ok := allow[key]; !ok {
			missing = append(missing, path+": "+key)
		}
	}

	appliance := filepath.Join(root, "appliance-cli")
	_ = filepath.Walk(appliance, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		if strings.Contains(path, string(filepath.Separator)+"cmd"+string(filepath.Separator)+"genlogo") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := string(data)
		for _, re := range goPatterns {
			for _, m := range re.FindAllStringSubmatch(text, -1) {
				checkKey(path, m[1])
			}
		}
		return nil
	})

	scriptRoots := []string{
		filepath.Join(root, "scripts", "productization"),
	}
	for _, dir := range scriptRoots {
		_ = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() {
				return err
			}
			if strings.Contains(path, string(filepath.Separator)+"image"+string(filepath.Separator)) {
				return nil
			}
			if !strings.HasSuffix(path, ".sh") {
				return nil
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			for _, m := range shellRe.FindAllString(string(data), -1) {
				key := strings.TrimPrefix(m, "$")
				key = strings.TrimPrefix(key, "{")
				key = strings.TrimSuffix(key, "}")
				key = strings.TrimSuffix(key, ":-")
				if i := strings.Index(key, ":"); i >= 0 {
					key = key[:i]
				}
				checkKey(path, key)
			}
			return nil
		})
	}

	// Ruling W9-1 TEST-OVERRIDES: the shipped start paths (amastan-stack-up and the stack-prepare
	// library) read test-gated paths through prep_test_gated_path only; every name read that way
	// must be on the list.
	gatedRe := regexp.MustCompile(`prep_test_gated_path\s+(AMASTAN_[A-Z0-9_]+)`)
	for _, rel := range shippedStartShell {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range gatedRe.FindAllStringSubmatch(string(data), -1) {
			checkKey(rel, m[1])
		}
	}

	if len(missing) > 0 {
		t.Fatalf("AMASTAN_* reads not in amastan-test-env-vars.list:\n%s", strings.Join(missing, "\n"))
	}
}

// shippedStartShell are the image start paths that honour test-gated paths (W9-1e).
var shippedStartShell = []string{
	"packaging/image/files/amastan-stack-up",
	"scripts/appliance/stack-prepare/lib-stack-prepare.sh",
}

// Ruling W9-1 TEST-OVERRIDES: the management egress test paths are on the list, and the shipped
// start paths read them only through prep_test_gated_path (honoured under the disposable-VM
// marker, the fixed path otherwise): no other line of code names them.
func TestShippedStartPathsReadTheEgressTestPathsOnlyUnderTheMarker(t *testing.T) {
	gated := map[string]struct{}{}
	for _, v := range TestGatedEnvVars() {
		gated[v] = struct{}{}
	}
	names := []string{"AMASTAN_MGMT_EGRESS_DIR", "AMASTAN_HOST_FIREWALL_SCRIPT"}
	for _, n := range names {
		if _, ok := gated[n]; !ok {
			t.Errorf("%s is not on amastan-test-env-vars.list", n)
		}
	}
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	for _, rel := range shippedStartShell {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]bool{}
		for i, line := range strings.Split(string(data), "\n") {
			code := strings.TrimSpace(line)
			if strings.HasPrefix(code, "#") {
				continue
			}
			for _, n := range names {
				if !strings.Contains(code, n) {
					continue
				}
				seen[n] = true
				if !regexp.MustCompile(`prep_test_gated_path\s+` + n + `\s`).MatchString(code) {
					t.Errorf("%s:%d reads %s outside prep_test_gated_path: %s", rel, i+1, n, code)
				}
			}
		}
		for _, n := range names {
			if !seen[n] {
				t.Errorf("%s no longer reads %s: update this test with the code", rel, n)
			}
		}
	}
}
