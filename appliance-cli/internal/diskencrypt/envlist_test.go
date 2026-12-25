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
		regexp.MustCompile(`ResolveTestPath\("([^"]+)"`),
		regexp.MustCompile(`TestEnvValue\("([^"]+)"\)`),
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
	// W9-SEC1: the other root-side starts that source the library or run a program.
	"packaging/image/files/amastan-ca-activated",
	"packaging/image/files/amastan-token-renew",
	"packaging/host/firewall/amastan-wait-online",
	"packaging/image/scripts/lib-provision.sh",
	// W9-SEC1 round 2 (RULING (CTO) W9-SEC1 R1): the disk and grow steps.
	"packaging/image/files/amastan-data-disk-boot",
	"packaging/image/files/amastan-data-disk-enrol",
	"packaging/image/files/amastan-grow-later",
	"packaging/image/files/amastan-grow-root",
}

// gatedCallRe is a call that honours a test-gated name only under the disposable-VM marker:
// prep_test_gated_path (lib-stack-prepare.sh), stack_test_gated_path (amastan-stack-up, before the
// library loads) or fw_test_gated_path (amastan-host-firewall.sh); W9-SEC1: ca_ (amastan-ca-activated),
// renew_ (amastan-token-renew), wo_ (amastan-wait-online) and provision_test_gated_path
// (lib-provision.sh), which call the helper's amastan_test_gated_path; round 2: disk_
// (amastan-data-disk-boot, amastan-data-disk-enrol) and grow_ (amastan-grow-later, amastan-grow-root).
const gatedCallRe = `\b(?:prep|stack|fw|ca|renew|wo|provision|disk|grow)_test_gated_path`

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

	// W9-SEC1: the reads W9-1 left ungated (reports/w9-sec1-env-overrides.md).
	"AMASTAN_STACK_MANIFEST":              {"packaging/image/files/amastan-stack-up"},
	"AMASTAN_STACK_LOADED_STAMP":          {"packaging/image/files/amastan-stack-up"},
	"AMASTAN_STACK_IMAGES_DIR":            {"packaging/image/files/amastan-stack-up"},
	"AMASTAN_STACK_WASM_TIMEOUT":          {"scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	"AMASTAN_STACK_POLL_SECONDS":          {"scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	"AMASTAN_CA_FOLLOWERS_STATE_DIR":      {"scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	"AMASTAN_STACK_ENVOY_WAIT_SECONDS":    {"scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	"AMASTAN_STACK_WAIT_PROGRESS_SECONDS": {"scripts/appliance/stack-prepare/lib-stack-prepare.sh"},
	"AMASTAN_RUNTIME_ENV":                 {"packaging/host/firewall/amastan-host-firewall.sh", "packaging/host/firewall/amastan-wait-online"},
	"AMASTAN_SETUP_DONE":                  {"packaging/host/firewall/amastan-host-firewall.sh"},
	"AMASTAN_HOST_FIREWALL_STATE_DIR":     {"packaging/host/firewall/amastan-host-firewall.sh"},
	"AMASTAN_FW_SYSTEMCTL":                {"packaging/host/firewall/amastan-host-firewall.sh"},
	"AMASTAN_NETWORKD_DIR":                {"packaging/host/firewall/amastan-wait-online"},
	"AMASTAN_WAIT_ONLINE_BIN":             {"packaging/host/firewall/amastan-wait-online"},
	"AMASTAN_ROOT":                        {"packaging/image/files/amastan-token-renew"},
	"AMASTAN_SYSTEMCTL":                   {"packaging/image/files/amastan-token-renew"},
}

// w9sec1Gated are the W9-SEC1 names read through a gated call in files beside the ones above
// (the same name, another reader), checked the same way.
var w9sec1Gated = map[string][]string{
	"AMASTAN_LAB_MARKER":         {"packaging/host/firewall/amastan-host-firewall.sh"},
	"AMASTAN_STACK_ROOT":         {"packaging/image/files/amastan-ca-activated"},
	"AMASTAN_STACK_RUNTIME":      {"packaging/image/files/amastan-ca-activated"},
	"AMASTAN_STACK_DOCKER":       {"packaging/image/files/amastan-ca-activated"},
	"AMASTAN_STACK_PREPARE_LIB":  {"packaging/image/files/amastan-ca-activated", "packaging/image/files/amastan-token-renew"},
	"AMASTAN_STACK_PYTHON":       {"packaging/image/files/amastan-stack-up"},
	"AMASTAN_DOCKER_DAEMON_JSON": {"packaging/image/scripts/lib-provision.sh"},
	// RULING (CTO) W9-SEC1 R1.
	"AMASTAN_SETUP_DONE":           {"packaging/image/files/amastan-token-renew"},
	"AMASTAN_DATA_DISK_ROOT":       {"packaging/image/files/amastan-data-disk-boot", "packaging/image/files/amastan-data-disk-enrol"},
	"AMASTAN_DISK_PASSPHRASE_FILE": {"packaging/image/files/amastan-data-disk-boot", "packaging/image/files/amastan-data-disk-enrol"},
	"AMASTAN_RECOVERY_PENDING":     {"packaging/image/files/amastan-data-disk-enrol"},
	"AMASTAN_TPM_EXTRA_PCRS":       {"packaging/image/files/amastan-data-disk-enrol"},
	"AMASTAN_SYSFS":                {"packaging/image/files/amastan-grow-later", "packaging/image/files/amastan-grow-root"},
	"AMASTAN_GROW_KEY_FILE":        {"packaging/image/files/amastan-grow-later"},
	"AMASTAN_BOOTSTRAP_KEY_STAGED": {"packaging/image/files/amastan-grow-later", "packaging/image/files/amastan-grow-root"},
	"AMASTAN_GROW_LV":              {"packaging/image/files/amastan-grow-later", "packaging/image/files/amastan-grow-root"},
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
	all := map[string][]string{}
	for _, m := range []map[string][]string{shippedStartGated, w9sec1Gated} {
		for n, files := range m {
			all[n] = append(all[n], files...)
		}
	}
	for n, files := range all {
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
				if n == "AMASTAN_STACK_ROOT" && code == handedToCompose[rel] {
					continue
				}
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

// W9-SEC1: a root-side start reads no AMASTAN_* name straight from its environment ($AMASTAN_X or
// ${AMASTAN_X...}) except a value the start sets itself. Every shell or Python program shipped in
// packaging/image/files and packaging/host/firewall, the stack-prepare library and lib-provision.sh
// are scanned, so a new direct read fails here.
var setByTheStart = map[string][]string{
	// amastan_sso_enabled_resolve (lib-sso-enabled.sh) sets both before use.
	"packaging/image/files/amastan-stack-up": {"AMASTAN_SSO_PRESENT", "AMASTAN_SSO_RAW"},
	// unset, then set by the start itself; an inherited value is only logged as ignored (R4f).
	"scripts/appliance/stack-prepare/lib-stack-prepare.sh": {"AMASTAN_MGMT_EGRESS"},
	// the image build's scripts set the script name before they source the library; the apt
	// options and the address pools are the library's own constants.
	"packaging/image/scripts/lib-provision.sh": {"AMASTAN_PROVISION_SCRIPT", "AMASTAN_APT_OPTS", "AMASTAN_DOCKER_ADDRESS_POOLS"},
	// W9-SEC1 R5: the enrol script hands both to its own inline Python (NAME=value python3 ...).
	w9sec1Enrol: {"AMASTAN_PCR_IDS", "AMASTAN_VERIFY_LUKS_META"},
}

// W9-SEC1 R5 (RULING (CTO) W9-SEC1 ROUND 4): first-boot-enrol.sh is scanned too. strippedAtTheStart
// are the names it reads after its start unsets every listed name (amastan_strip_test_gated_env)
// unless --i-am-a-disposable-vm and the marker are both there. The test pins each one: listed (so
// the strip removes it), read only after the strip, still read. AMASTAN_TPM_EXTRA_PCRS is not here:
// it goes through amastan_test_gated_path, so an inherited value is named as ignored. May only shrink.
const w9sec1Enrol = "scripts/productization/disk-encryption/first-boot-enrol.sh"

var strippedAtTheStart = map[string][]string{
	w9sec1Enrol: {"AMASTAN_BOOTSTRAP_KEY_FILE", "AMASTAN_DISK_CALL_LOG", "AMASTAN_DISK_MAPPER",
		"AMASTAN_DISK_PASSPHRASE_FILE", "AMASTAN_FORCE_TPM_ABSENT", "AMASTAN_PRINT_TTY",
		"AMASTAN_RECOVERY_PENDING", "AMASTAN_RECOVERY_VERIFY_FILE", "AMASTAN_REENCRYPT_RESILIENCE",
		"AMASTAN_SKIP_INITRAMFS", "AMASTAN_SYSFS_BLOCK"},
}

// w9sec1Open are direct reads W9-SEC1 round 1 did not gate. Each is named in
// reports/w9-sec1-env-overrides.md (Round 1, open questions); this map may only shrink.
// handedToCompose (RULING (CTO) W9-SEC1 R1, goblin.yml:78) are the only lines that name
// AMASTAN_STACK_ROOT outside a gated call: each start exports its resolved readonly root for
// compose's interpolation; no other line is a read the gate allows.
var handedToCompose = map[string]string{
	"packaging/image/files/amastan-stack-up":     "export AMASTAN_STACK_ROOT=$ROOT",
	"packaging/image/files/amastan-ca-activated": "export AMASTAN_STACK_ROOT=$ROOT",
}

// Round 2 (RULING (CTO) W9-SEC1 R1): every one is gated; the map stays empty.
var w9sec1Open = map[string][]string{}

// removedOverrides were read from the environment and nothing needs them (W9-SEC1): fixed values.
var removedOverrides = []string{"AMASTAN_CLASSIFY_JWT_DAYS", "AMASTAN_SERVICE_TOKEN_DAYS", "AMASTAN_TOKEN_RENEW_DAYS"}

func TestShippedStartFilesReadNoAMASTANNameStraightFromTheEnvironment(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	shellRead := regexp.MustCompile(`\$\{?!?(AMASTAN_[A-Z0-9_]+)`)
	pyRead := regexp.MustCompile(`(?:environ(?:\.get)?\(?\[?|getenv\()\s*["'](AMASTAN_[A-Z0-9_]+)`)
	var files []string
	for _, dir := range []string{"packaging/image/files", "packaging/host/firewall"} {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if !e.Type().IsRegular() {
				continue
			}
			rel := dir + "/" + e.Name()
			data, err := os.ReadFile(filepath.Join(root, rel))
			if err != nil {
				t.Fatal(err)
			}
			first, _, _ := strings.Cut(string(data), "\n")
			if strings.HasPrefix(first, "#!") && (strings.Contains(first, "sh") || strings.Contains(first, "python")) {
				files = append(files, rel)
			}
		}
	}
	files = append(files, "scripts/appliance/stack-prepare/lib-stack-prepare.sh", "packaging/image/scripts/lib-provision.sh", w9sec1Enrol)
	if len(files) < 10 {
		t.Fatalf("scanned only %d files: %v", len(files), files)
	}
	allowed := func(rel, name string) bool {
		for _, m := range []map[string][]string{setByTheStart, w9sec1Open, strippedAtTheStart} {
			for _, n := range m[rel] {
				if n == name {
					return true
				}
			}
		}
		return false
	}
	seenOpen := map[string]bool{}
	for _, rel := range files {
		data, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			code := strings.TrimSpace(line)
			if strings.HasPrefix(code, "#") {
				continue
			}
			for _, re := range []*regexp.Regexp{shellRead, pyRead} {
				for _, m := range re.FindAllStringSubmatch(code, -1) {
					for _, r := range removedOverrides {
						if m[1] == r {
							t.Errorf("%s:%d reads %s, which has a fixed value now: %s", rel, i+1, r, code)
						}
					}
					if allowed(rel, m[1]) {
						seenOpen[rel+" "+m[1]] = true
						continue
					}
					t.Errorf("%s:%d reads %s straight from the environment (use the file's gated call): %s", rel, i+1, m[1], code)
				}
			}
		}
	}
	for rel, names := range w9sec1Open {
		for _, n := range names {
			if !seenOpen[rel+" "+n] {
				t.Errorf("%s no longer reads %s: remove it from w9sec1Open", rel, n)
			}
		}
	}
	for rel, names := range strippedAtTheStart {
		for _, n := range names {
			if !seenOpen[rel+" "+n] {
				t.Errorf("%s no longer reads %s: remove it from strippedAtTheStart", rel, n)
			}
		}
	}
}

func TestTheEnrolScriptReadsAStrippedNameOnlyAfterItsStrip(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	data, err := os.ReadFile(filepath.Join(root, w9sec1Enrol))
	if err != nil {
		t.Fatal(err)
	}
	listed := map[string]bool{}
	for _, n := range TestGatedEnvVars() {
		listed[n] = true
	}
	lines := strings.Split(string(data), "\n")
	strip := -1
	for i, line := range lines {
		if strings.TrimSpace(line) == `amastan_strip_test_gated_env "$ENROL_TEST_ENV_LIST"` {
			if strip >= 0 {
				t.Fatalf("%s: more than one strip (:%d, :%d)", w9sec1Enrol, strip+1, i+1)
			}
			strip = i
		}
	}
	if strip < 0 {
		t.Fatalf("%s: no amastan_strip_test_gated_env line", w9sec1Enrol)
	}
	read := regexp.MustCompile(`\$\{?!?(AMASTAN_[A-Z0-9_]+)`)
	for _, n := range strippedAtTheStart[w9sec1Enrol] {
		if !listed[n] {
			t.Errorf("%s is not on amastan-test-env-vars.list: the strip would keep it", n)
		}
	}
	for i, line := range lines[:strip] {
		code := strings.TrimSpace(line)
		if strings.HasPrefix(code, "#") {
			continue
		}
		for _, m := range read.FindAllStringSubmatch(code, -1) {
			t.Errorf("%s:%d reads %s before the strip: %s", w9sec1Enrol, i+1, m[1], code)
		}
	}
}

// privFailsClosed (W9-SEC1 R3) is the one direct read cmd/amastan-priv keeps: AMASTAN_PRIV_DRY
// without the disposable-VM marker refuses the verb (exit 2, audited "error:dry_refused"), so a
// value the gate would drop never turns a dry run into a live one.
var privFailsClosed = map[string]string{
	"cmd/amastan-priv/main.go": `os.Getenv("AMASTAN_PRIV_DRY")`,
}

// W9-SEC1 R3 (RULING (CTO) W9-SEC1 R2, P2): amastan-priv runs as root; every value it takes from
// its environment goes through ResolveTestEnv (honoured only under the disposable-VM marker).
func TestAmastanPrivReadsItsEnvironmentOnlyThroughTheGate(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", "..", ".."))
	dir := "appliance-cli/cmd/amastan-priv"
	entries, err := os.ReadDir(filepath.Join(root, dir))
	if err != nil {
		t.Fatal(err)
	}
	read := regexp.MustCompile(`os\.(?:Getenv|LookupEnv)\([^)]*\)`)
	scanned, seenKept := 0, map[string]bool{}
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".go") || strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		scanned++
		rel := "cmd/amastan-priv/" + e.Name()
		data, err := os.ReadFile(filepath.Join(root, dir, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(data), "\n") {
			code := strings.TrimSpace(line)
			if strings.HasPrefix(code, "//") {
				continue
			}
			for _, m := range read.FindAllString(code, -1) {
				if privFailsClosed[rel] == m {
					seenKept[rel] = true
					continue
				}
				t.Errorf("%s:%d reads %s straight from the environment (use diskencrypt.ResolveTestEnv): %s", rel, i+1, m, code)
			}
		}
	}
	if scanned < 10 {
		t.Fatalf("scanned only %d files in %s", scanned, dir)
	}
	for rel := range privFailsClosed {
		if !seenKept[rel] {
			t.Errorf("%s no longer reads %s: remove it from privFailsClosed", rel, privFailsClosed[rel])
		}
	}
}

// removedGoOverrides (W9-SEC1 R4) were read from the environment and nothing needs them: fixed values.
var removedGoOverrides = []string{"AMASTAN_PROBE_DNS_NAME", "AMASTAN_UPDATE_PROBE_HOST"}

// W9-SEC1 R5 (review A P4): a removed override is not on the list either (nothing reads it).
func TestARemovedOverrideIsNotOnTheList(t *testing.T) {
	for _, n := range TestGatedEnvVars() {
		for _, r := range append(append([]string{}, removedGoOverrides...), removedOverrides...) {
			if n == r {
				t.Errorf("%s is still on amastan-test-env-vars.list; nothing reads it", n)
			}
		}
	}
}

// W9-SEC1 R4 (RULING (CTO) W9-SEC1 ROUND 3): no appliance-cli package outside the gate file reads a
// name on the test-gated list straight from the environment; the read goes through ResolveTestEnv or
// ResolveTestPath (honoured only under the disposable-VM marker). The only exception is
// privFailsClosed, pinned by TestPrivDryWithoutTheMarkerRefusesTheVerb.
func TestNoAppliancePackageReadsAListedNameStraightFromTheEnvironment(t *testing.T) {
	root := filepath.Clean(filepath.Join("..", ".."))
	listed := map[string]bool{}
	for _, v := range TestGatedEnvVars() {
		listed[v] = true
	}
	direct := regexp.MustCompile(`\b(?:os\.Getenv|os\.LookupEnv|envOr)\(\s*"(AMASTAN_[A-Z0-9_]+)"\s*(?:,[^)]*)?\)`)
	anyRead := regexp.MustCompile(`\b(?:os\.Getenv|os\.LookupEnv|envOr|ResolveTestEnv|ResolveTestPath|TestEnvValue)\(\s*"(AMASTAN_[A-Z0-9_]+)"`)
	gate := filepath.Join("internal", "diskencrypt", "envgate.go")
	scanned, seenKept := 0, map[string]bool{}
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, path)
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") || rel == gate {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		scanned++
		rel = filepath.ToSlash(rel)
		for i, line := range strings.Split(string(data), "\n") {
			code := strings.TrimSpace(line)
			if strings.HasPrefix(code, "//") {
				continue
			}
			for _, m := range anyRead.FindAllStringSubmatch(code, -1) {
				for _, r := range removedGoOverrides {
					if m[1] == r {
						t.Errorf("%s:%d reads %s, which has a fixed value now: %s", rel, i+1, r, code)
					}
				}
			}
			for _, m := range direct.FindAllStringSubmatch(code, -1) {
				if !listed[m[1]] {
					continue
				}
				if privFailsClosed[rel] == m[0] {
					seenKept[rel] = true
					continue
				}
				t.Errorf("%s:%d reads %s straight from the environment (use diskencrypt.ResolveTestEnv / ResolveTestPath): %s", rel, i+1, m[1], code)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 100 {
		t.Fatalf("scanned only %d files under %s", scanned, root)
	}
	for rel := range privFailsClosed {
		if !seenKept[rel] {
			t.Errorf("%s no longer reads %s: remove it from privFailsClosed", rel, privFailsClosed[rel])
		}
	}
}
