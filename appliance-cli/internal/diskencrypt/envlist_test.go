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
	gatedRe := regexp.MustCompile(gatedCallRe + `\s+(AMASTAN_[A-Z0-9_]+)`)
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

// shippedStartShell are the image start paths that honour test-gated paths (W9-1e), and the host
// firewall, whose W9-1e reads follow the same rule (ruling W9-1 GATE-ROOT).
var shippedStartShell = []string{
	"packaging/image/files/amastan-stack-up",
	"scripts/appliance/stack-prepare/lib-stack-prepare.sh",
	"packaging/host/firewall/amastan-host-firewall.sh",
}

// gatedCallRe is a call that honours a test-gated name only under the disposable-VM marker:
// prep_test_gated_path (lib-stack-prepare.sh), stack_test_gated_path (amastan-stack-up, before the
// library loads) or fw_test_gated_path (amastan-host-firewall.sh).
const gatedCallRe = `\b(?:prep|stack|fw)_test_gated_path`

// shippedStartGated are the names read only through a gated call, and the files that read them
// (rulings W9-1 TEST-OVERRIDES, SHIPPED-ENV-OVERRIDES, GATE-ROOT, GATE-BEFORE-SOURCE and GATE-EXEC). A name
// is checked only in the files it is mapped to: the r1.1.0 reads elsewhere are W9-SEC1
// (amastan-host-firewall.sh's AMASTAN_LAB_MARKER, for one).
var shippedStartGated = map[string][]string{
	"AMASTAN_MGMT_EGRESS_DIR":      {"packaging/image/files/amastan-stack-up", "scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	"AMASTAN_HOST_FIREWALL_SCRIPT": {"packaging/image/files/amastan-stack-up", "scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	"AMASTAN_LAB_MARKER":           {"scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	"AMASTAN_STACK_PREPARE_LIB":    {"packaging/image/files/amastan-stack-up"},
	"AMASTAN_STACK_ROOT":           {"packaging/image/files/amastan-stack-up"},
	// Ruling W9-1 GATE-BEFORE-SOURCE: every file the start sources or runs before the egress gate.
	"AMASTAN_STACK_RUNTIME":    {"packaging/image/files/amastan-stack-up"},
	"AMASTAN_STACK_LIB_VERIFY": {"packaging/image/files/amastan-stack-up"},
	"AMASTAN_STACK_DOCKER":     {"packaging/image/files/amastan-stack-up"},
	"AMASTAN_STACK_ZSTD":       {"packaging/image/files/amastan-stack-up"},
	"AMASTAN_SSO_LIB":          {"packaging/image/files/amastan-stack-up", "scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	// Ruling W9-1 GATE-EXEC: a program the environment chooses and the start runs before the gate.
	"AMASTAN_STACK_PREPARE_DIR": {"scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	"AMASTAN_STACK_PYTHON":      {"scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	"AMASTAN_PRIV_BIN":          {"scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	// W9-4 (on the rebase onto W9-1): the Keycloak truststore folder prep_dirs creates as root.
	"AMASTAN_KEYCLOAK_TRUSTSTORE_DIR": {"scripts/appliance/stack-prepare/lib-stack-prepare.sh"},

	"AMASTAN_MGMT_EGRESS_STATE":        {"packaging/host/firewall/amastan-host-firewall.sh"},
	"AMASTAN_MGMT_EGRESS_STATE_WRITER": {"packaging/host/firewall/amastan-host-firewall.sh"},
	"AMASTAN_MGMT_EGRESS_CHECKER":      {"packaging/host/firewall/amastan-host-firewall.sh"},
	"AMASTAN_HOST_FIREWALL_NOW":        {"packaging/host/firewall/amastan-host-firewall.sh"},
}

// Rulings W9-1 TEST-OVERRIDES, SHIPPED-ENV-OVERRIDES and GATE-ROOT: every mapped name is on the
// list, and in each file it is mapped to, every code line that names it (as a whole name) is a
// gated call (honoured under the disposable-VM marker, the fixed value otherwise).
// check_mgmt_egress_subnet.py's AMASTAN_DOCKER_DAEMON_JSON is checked by
// tests/scripts/test_w9_1e_checker_test_env.py.
func TestShippedStartPathsReadTheEgressTestPathsOnlyUnderTheMarker(t *testing.T) {
	gated := map[string]struct{}{}
	for _, v := range TestGatedEnvVars() {
		gated[v] = struct{}{}
	}
	for _, n := range []string{"AMASTAN_DOCKER_DAEMON_JSON"} {
		if _, ok := gated[n]; !ok {
			t.Errorf("%s is not on amastan-test-env-vars.list", n)
		}
	}
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	for n, files := range shippedStartGated {
		if _, ok := gated[n]; !ok {
			t.Errorf("%s is not on amastan-test-env-vars.list", n)
		}
		name := regexp.MustCompile(`(^|[^A-Z0-9_])` + n + `([^A-Z0-9_]|$)`)
		call := regexp.MustCompile(gatedCallRe + `\s+` + n + `\s`)
		for _, rel := range files {
			data, err := os.ReadFile(filepath.Join(root, rel))
			if err != nil {
				t.Fatal(err)
			}
			seen := false
			for i, line := range strings.Split(string(data), "\n") {
				code := strings.TrimSpace(line)
				if strings.HasPrefix(code, "#") || !name.MatchString(code) {
					continue
				}
				seen = true
				if !call.MatchString(code) {
					t.Errorf("%s:%d reads %s outside a gated call: %s", rel, i+1, n, code)
				}
			}
			if !seen {
				t.Errorf("%s no longer reads %s: update this test with the code", rel, n)
			}
		}
	}
}
