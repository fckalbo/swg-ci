package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"gopkg.in/yaml.v3"
)

// W4-HW-a round 5 (CTO on bc-cf36f0cd): Lite's SWG_ML_DISABLED=1 must never be
// emptied by a later modules passthrough or by FullApply clearing on AVX.

func TestRuntimeMLDisabledValuePackTimesAVX(t *testing.T) {
	// pack × AVX (AVX ⇒ AI not blocked; no AVX ⇒ AIBlocked).
	cases := []struct {
		name      string
		pack      PackID
		hasAVX    bool
		wantValue string
	}{
		{"lite_no_avx", PackCommunityLite, false, "1"},
		{"lite_avx", PackCommunityLite, true, "1"},
		{"community_no_avx", PackCommunityStandard, false, "1"},
		{"community_avx", PackCommunityStandard, true, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			aiBlocked := !c.hasAVX
			got := RuntimeMLDisabledValue(c.pack, aiBlocked)
			if got != c.wantValue {
				t.Fatalf("RuntimeMLDisabledValue(%s, aiBlocked=%v)=%q want %q",
					c.pack, aiBlocked, got, c.wantValue)
			}
		})
	}
}

func TestFullApplyLitePackNeverClearsSWGMLDisabled(t *testing.T) {
	// Lite has no Triton: even with AVX, Setup must keep SWG_ML_DISABLED=1.
	root := t.TempDir()
	writeAVXFixture(t, root, "sse4_2 avx")
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	d, _, _ := fullapplyFixture(t)
	d.Pack = PackCommunityLite
	d.Preflight = RunPreflight()

	runner := &plan.FakeRunner{}
	if _, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"}); err != nil {
		t.Fatal(err)
	}
	got := runtimeSetValue(t, runner, "SWG_ML_DISABLED")
	if got != "1" {
		t.Fatalf("Lite pack must runtime-set SWG_ML_DISABLED=1 (never clear), got %q", got)
	}
}

func TestComposeMergeLitePinSurvivesEmptyHostEnv(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	// Pure-Go/YAML merge of Setup's real -f order (no docker). Empty/unset host
	// env must not empty Lite's pin; Community stays passthrough.
	repo, err := stackenv.FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	install := stackenv.LinkInstallRootForTest(t, repo)

	type hostCase struct {
		name string
		env  map[string]string // nil = unset; present "" = empty
	}
	hosts := []hostCase{
		{"unset", nil},
		{"empty", map[string]string{"SWG_ML_DISABLED": ""}},
		{"one", map[string]string{"SWG_ML_DISABLED": "1"}},
	}

	for _, pack := range []struct {
		wizard string
		want   func(host string) string
	}{
		{"community-lite", func(string) string { return "1" }},
		{"community-standard", func(host string) string {
			if host == "1" {
				return "1"
			}
			return ""
		}},
	} {
		t.Run(pack.wizard, func(t *testing.T) {
			cmd, err := stackenv.CommunityComposeCmd(install, pack.wizard)
			if err != nil {
				t.Fatal(err)
			}
			files := composeDashFFiles(t, cmd)
			if len(files) == 0 {
				t.Fatal("compose argv has no -f files")
			}
			for _, h := range hosts {
				t.Run(h.name, func(t *testing.T) {
					hostVal := ""
					if h.env != nil {
						hostVal = h.env["SWG_ML_DISABLED"]
					}
					want := pack.want(hostVal)
					merged := mergeComposeEnvByFileOrder(t, install, files, h.env)
					sidecars := 0
					for _, name := range []string{"sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"} {
						env, ok := merged[name]
						if !ok {
							continue
						}
						// Every Setup plane sidecar (a–d) must carry SWG_ML_DISABLED
						// after the last -f writer (Lite pin or modules passthrough).
						// Profile "single" service "sidecar" is out of scope.
						got, ok := env["SWG_ML_DISABLED"]
						if !ok {
							t.Fatalf("pack=%s host=%s service=%s missing SWG_ML_DISABLED (files tail %v)",
								pack.wizard, h.name, name, filesTail(files, 4))
						}
						sidecars++
						if got != want {
							t.Fatalf("pack=%s host=%s service=%s SWG_ML_DISABLED=%q want %q (files tail %v)",
								pack.wizard, h.name, name, got, want, filesTail(files, 4))
						}
					}
					if sidecars == 0 {
						t.Fatal("no plane sidecar with SWG_ML_DISABLED in merged compose files")
					}
				})
			}
		})
	}
}

func composeDashFFiles(t *testing.T, composeCmd string) []string {
	t.Helper()
	tokens := strings.Fields(composeCmd)
	var files []string
	for i := 0; i < len(tokens); i++ {
		if tokens[i] == "-f" && i+1 < len(tokens) {
			files = append(files, tokens[i+1])
			i++
		}
	}
	return files
}

func filesTail(files []string, n int) []string {
	if len(files) <= n {
		return files
	}
	return files[len(files)-n:]
}

// mergeComposeEnvByFileOrder merges service environment lists in -f order (later
// file wins by key), then interpolates ${VAR:-} from hostEnv (absent = unset).
func mergeComposeEnvByFileOrder(t *testing.T, root string, files []string, hostEnv map[string]string) map[string]map[string]string {
	t.Helper()
	out := map[string]map[string]string{}
	for _, rel := range files {
		raw, err := os.ReadFile(filepath.Join(root, rel))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		var doc struct {
			Services map[string]struct {
				Environment yaml.Node `yaml:"environment"`
			} `yaml:"services"`
		}
		if err := yaml.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("yaml %s: %v", rel, err)
		}
		for name, svc := range doc.Services {
			lines, err := composeEnvLines(svc.Environment)
			if err != nil {
				t.Fatalf("%s %s: %v", rel, name, err)
			}
			if len(lines) == 0 {
				continue
			}
			if out[name] == nil {
				out[name] = map[string]string{}
			}
			for _, line := range lines {
				k, v, ok := strings.Cut(line, "=")
				if !ok {
					continue
				}
				out[name][k] = interpolateComposeDefault(v, hostEnv)
			}
		}
	}
	return out
}

func interpolateComposeDefault(val string, hostEnv map[string]string) string {
	// ${NAME:-default} or ${NAME:-}
	if !strings.HasPrefix(val, "${") || !strings.HasSuffix(val, "}") {
		return val
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(val, "${"), "}")
	name, def, ok := strings.Cut(inner, ":-")
	if !ok {
		return val
	}
	if hostEnv == nil {
		return def
	}
	if v, set := hostEnv[name]; set {
		if v == "" {
			return def
		}
		return v
	}
	return def
}
