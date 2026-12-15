package setup

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"gopkg.in/yaml.v3"
)

// W4-HW-a round 3 (CTO): AI-off must be the Lite no-AI path (SWG_ML_DISABLED), and
// FullApply must re-run preflight (never trust a stale/missing draft snapshot).

func TestOfferAIPartsNeverRunFailsClosed(t *testing.T) {
	d := GoldenDraft(GoldenHardware())
	// Zero Preflight — never run. Must not treat that as "AI allowed".
	if OfferAIParts(d) {
		t.Fatal(`OfferAIParts must fail closed when preflight never ran (not "AI allowed because preflight never ran")`)
	}
	msg := AIPartsBlockMessage(d)
	if msg == "" {
		t.Fatal("fail-closed AI block must carry a plain reason")
	}
}

func TestFullApplyRerunsPreflightIgnoresStaleAllow(t *testing.T) {
	root := t.TempDir()
	writeAVXFixture(t, root, "fpu sse sse2 sse4_2") // no AVX on the box
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	d, _, _ := fullapplyFixture(t)
	d.Pack = PackCommunityStandard
	// Stale draft snapshot claims AI is fine (what a missing/stale preflight used to imply).
	d.Preflight = PreflightReport{
		HasAVX: true, HasSSE42: true, AIBlocked: false,
		Issues: []PreflightIssue{{ID: "avx", Level: "ok", Message: "stale"}},
	}

	runner := &plan.FakeRunner{}
	res, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.AIBlocked {
		t.Fatal("FullApply must re-run RunPreflight and block AI on a no-AVX box; stale draft allow must not win")
	}
	if !strings.Contains(strings.ToLower(res.AIBlockReason), "avx") {
		t.Fatalf("AI block reason must name AVX, got %q", res.AIBlockReason)
	}
}

func TestFullApplyNoAVXWritesSWGMLDisabled(t *testing.T) {
	root := t.TempDir()
	writeAVXFixture(t, root, "fpu sse sse2 sse4_2")
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	d, _, _ := fullapplyFixture(t)
	d.Pack = PackCommunityStandard
	d.Preflight = PreflightReport{} // missing snapshot — FullApply must still probe

	runner := &plan.FakeRunner{}
	res, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	if !res.AIBlocked {
		t.Fatal("no-AVX apply must report AIBlocked")
	}
	got := runtimeSetValue(t, runner, "SWG_ML_DISABLED")
	if got != "1" {
		t.Fatalf("no-AVX apply must runtime-set SWG_ML_DISABLED=1 (Lite no-AI path), got %q", got)
	}
}

func TestFullApplyWithAVXOmitsSWGMLDisabled(t *testing.T) {
	// Round 4 supersedes round-3 "omit": with AVX, Setup must clear a prior AI-off
	// via runtime-set (empty or 0). Kept under this name so older reports still find it.
	root := t.TempDir()
	writeAVXFixture(t, root, "sse4_2 avx")
	SetPreflightRootForTest(root)
	t.Cleanup(ResetPreflightRootForTest)

	d, _, _ := fullapplyFixture(t)
	d.Pack = PackCommunityStandard
	d.Preflight = RunPreflight()

	runner := &plan.FakeRunner{}
	res, err := FullApply(d, plan.Current{}, ApplyConfig{Runner: runner, FakeRecord: true, AdminPassword: "CorrectHorseBattery1"})
	if err != nil {
		t.Fatal(err)
	}
	if res.AIBlocked {
		t.Fatal("AVX+SSE4.2 apply must not block AI")
	}
	got := runtimeSetValue(t, runner, "SWG_ML_DISABLED")
	if got != "" && got != "0" {
		t.Fatalf("with AVX, SWG_ML_DISABLED must be cleared (empty or 0), got %q", got)
	}
}

func TestCommunityPackPassesSWGMLDisabledToEverySidecar(t *testing.T) {
	packPath := filepath.Join(repoRootFromSetup(t), "compose", "packs", "community-pack.yml")
	raw, err := os.ReadFile(packPath)
	if err != nil {
		t.Fatal(err)
	}
	sidecars := communityPackSidecarEnv(t, raw)
	if len(sidecars) == 0 {
		t.Fatal("community-pack.yml must define at least one sidecar-* service")
	}
	for name, lines := range sidecars {
		found := false
		for _, line := range lines {
			if line == "SWG_ML_DISABLED=${SWG_ML_DISABLED:-}" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("community-pack.yml %s must pass through SWG_ML_DISABLED=${SWG_ML_DISABLED:-} (got %v)", name, lines)
		}
	}

	// Compose config with the env set: every sidecar-* resolves to SWG_ML_DISABLED=1.
	resolved := interpolateSidecarEnv(sidecars, map[string]string{"SWG_ML_DISABLED": "1"})
	for name, env := range resolved {
		if env["SWG_ML_DISABLED"] != "1" {
			t.Fatalf("with SWG_ML_DISABLED=1, %s must receive SWG_ML_DISABLED=1, got %q", name, env["SWG_ML_DISABLED"])
		}
	}
	// AVX path: unset → empty (today's value).
	resolvedEmpty := interpolateSidecarEnv(sidecars, map[string]string{})
	for name, env := range resolvedEmpty {
		if v := env["SWG_ML_DISABLED"]; v != "" {
			t.Fatalf("with env unset, %s SWG_ML_DISABLED must be empty, got %q", name, v)
		}
	}
}

func TestAIOffMessagePinsNOAIUnknownActionDefault(t *testing.T) {
	cfgPath := filepath.Join(repoRootFromSetup(t), "sidecar", "app", "config.py")
	body, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	// config.py: SWG_NO_AI_UNKNOWN_ACTION = (os.getenv(...) or "allow").strip().lower()
	re := regexp.MustCompile(`SWG_NO_AI_UNKNOWN_ACTION\s*=\s*\(os\.getenv\("SWG_NO_AI_UNKNOWN_ACTION"\)\s*or\s*"([^"]+)"\)`)
	m := re.FindSubmatch(body)
	if m == nil {
		t.Fatal("could not read SWG_NO_AI_UNKNOWN_ACTION default from sidecar/app/config.py")
	}
	pyDefault := string(m[1])
	if noAIUnknownActionDefault != pyDefault {
		t.Fatalf("Go noAIUnknownActionDefault=%q must match config.py default %q (do not hard-code a divergent value in the message)", noAIUnknownActionDefault, pyDefault)
	}
	if !strings.Contains(aiBlockMsgAVX, "SWG_NO_AI_UNKNOWN_ACTION") {
		t.Fatalf("AI-off message must name SWG_NO_AI_UNKNOWN_ACTION: %q", aiBlockMsgAVX)
	}
	if !strings.Contains(aiBlockMsgAVX, noAIUnknownActionDefault) {
		t.Fatalf("AI-off message must name default %q from the pinned constant: %q", noAIUnknownActionDefault, aiBlockMsgAVX)
	}
}

func repoRootFromSetup(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	// internal/setup → appliance-cli → repo root
	root := filepath.Clean(filepath.Join(wd, "..", "..", ".."))
	if _, err := os.Stat(filepath.Join(root, "compose", "packs", "community-pack.yml")); err != nil {
		t.Fatalf("repo root from %s: %v", wd, err)
	}
	return root
}

func communityPackSidecarEnv(t *testing.T, raw []byte) map[string][]string {
	t.Helper()
	var doc struct {
		Services map[string]struct {
			Environment yaml.Node `yaml:"environment"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	out := map[string][]string{}
	for name, svc := range doc.Services {
		if !strings.HasPrefix(name, "sidecar-") {
			continue
		}
		lines, err := composeEnvLines(svc.Environment)
		if err != nil {
			t.Fatalf("%s environment: %v", name, err)
		}
		out[name] = lines
	}
	return out
}

func composeEnvLines(n yaml.Node) ([]string, error) {
	switch n.Kind {
	case 0:
		return nil, nil
	case yaml.SequenceNode:
		var lines []string
		for _, c := range n.Content {
			switch c.Kind {
			case yaml.ScalarNode:
				lines = append(lines, c.Value)
			case yaml.MappingNode:
				if len(c.Content) >= 2 {
					lines = append(lines, c.Content[0].Value+"="+c.Content[1].Value)
				}
			}
		}
		return lines, nil
	case yaml.MappingNode:
		var lines []string
		for i := 0; i+1 < len(n.Content); i += 2 {
			lines = append(lines, n.Content[i].Value+"="+n.Content[i+1].Value)
		}
		return lines, nil
	default:
		return nil, nil
	}
}

func interpolateSidecarEnv(sidecars map[string][]string, env map[string]string) map[string]map[string]string {
	out := map[string]map[string]string{}
	re := regexp.MustCompile(`^([A-Z0-9_]+)=\$\{([A-Z0-9_]+):-\}$`)
	for name, lines := range sidecars {
		m := map[string]string{}
		for _, line := range lines {
			if sm := re.FindStringSubmatch(line); sm != nil {
				m[sm[1]] = env[sm[2]]
				continue
			}
			if k, v, ok := strings.Cut(line, "="); ok {
				m[k] = v
			}
		}
		out[name] = m
	}
	return out
}
