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

	if len(missing) > 0 {
		t.Fatalf("AMASTAN_* reads not in amastan-test-env-vars.list:\n%s", strings.Join(missing, "\n"))
	}
}
