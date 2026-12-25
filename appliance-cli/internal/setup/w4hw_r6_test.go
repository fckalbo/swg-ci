package setup

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"gopkg.in/yaml.v3"
)

// W4-HW-a round 6 (CTO on bc-1226617a + host gate): unknown/empty pack fail-safe;
// per-layout last-writer for SWG_ML_DISABLED (replaces r4 synthetic union grep).

func TestRuntimeMLDisabledValueEveryPackPlusUnknown(t *testing.T) {
	// Every Packs() entry × AVX on/off, plus unknown and empty → AI off ("1") for
	// unknown/empty regardless of AVX.
	for _, p := range Packs() {
		for _, hasAVX := range []bool{false, true} {
			name := string(p.ID) + "_avx_" + boolStr(hasAVX)
			t.Run(name, func(t *testing.T) {
				aiBlocked := !hasAVX
				got := RuntimeMLDisabledValue(p.ID, aiBlocked)
				want := ""
				if stackenv.DeployPackFromWizard(string(p.ID)) == "lite" || aiBlocked {
					want = "1"
				}
				if got != want {
					t.Fatalf("RuntimeMLDisabledValue(%s, aiBlocked=%v)=%q want %q",
						p.ID, aiBlocked, got, want)
				}
			})
		}
	}
	for _, c := range []struct {
		name string
		pack PackID
	}{
		{"empty", ""},
		{"unknown", "no-such-pack"},
	} {
		for _, hasAVX := range []bool{false, true} {
			t.Run(c.name+"_avx_"+boolStr(hasAVX), func(t *testing.T) {
				got := RuntimeMLDisabledValue(c.pack, !hasAVX)
				if got != "1" {
					t.Fatalf("RuntimeMLDisabledValue(%q, aiBlocked=%v)=%q want \"1\" (fail-safe AI off)",
						c.pack, !hasAVX, got)
				}
			})
		}
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func TestComposeLastWriterSWGMLDisabledPerLayout(t *testing.T) {
	// W9-SEC1 R5: Setup always writes the scheme; http is what the builder guessed before (setup only).
	t.Setenv("ADMIN_UI_SCHEME", "http")
	// Per real argv -f order: last writer of SWG_ML_DISABLED on every plane sidecar.
	// Lite → literal 1 from lite-ml-pin.yml after modules; Community/HA → passthrough
	// from sidecar-runtime-env.yml (HA has no pack file).
	repo, err := stackenv.FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	install := stackenv.LinkInstallRootForTest(t, repo)

	layouts := []struct {
		name      string
		cmd       func() (string, error)
		wantLast  string // basename of last -f that sets the key
		wantValue string // raw compose value (before host interp), e.g. "1" or "${SWG_ML_DISABLED:-}"
	}{
		{
			name: "lite",
			cmd: func() (string, error) {
				return stackenv.CommunityComposeCmd(install, "community-lite")
			},
			wantLast:  "lite-ml-pin.yml",
			wantValue: "1",
		},
		{
			name: "community",
			cmd: func() (string, error) {
				return stackenv.CommunityComposeCmd(install, "community-standard")
			},
			wantLast:  "sidecar-runtime-env.yml",
			wantValue: "${SWG_ML_DISABLED:-}",
		},
		{
			name: "ha",
			cmd: func() (string, error) {
				return stackenv.HAComposeCmd(install)
			},
			wantLast:  "sidecar-runtime-env.yml",
			wantValue: "${SWG_ML_DISABLED:-}",
		},
	}

	for _, lay := range layouts {
		t.Run(lay.name, func(t *testing.T) {
			cmd, err := lay.cmd()
			if err != nil {
				t.Fatal(err)
			}
			files := composeDashFFiles(t, cmd)
			if len(files) == 0 {
				t.Fatal("compose argv has no -f files")
			}
			lastBySvc := map[string]struct{ file, value string }{}
			for _, rel := range files {
				raw, err := os.ReadFile(filepath.Join(install, rel))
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
				base := filepath.Base(rel)
				for name, svc := range doc.Services {
					if !isPlaneSidecarName(name) {
						continue
					}
					lines, err := composeEnvLines(svc.Environment)
					if err != nil {
						t.Fatalf("%s %s: %v", rel, name, err)
					}
					for _, line := range lines {
						k, v, ok := strings.Cut(line, "=")
						if !ok || k != "SWG_ML_DISABLED" {
							continue
						}
						lastBySvc[name] = struct{ file, value string }{base, v}
					}
				}
			}
			for _, must := range []string{"sidecar-a", "sidecar-b", "sidecar-c", "sidecar-d"} {
				got, ok := lastBySvc[must]
				if !ok {
					t.Fatalf("layout %s: %s has no SWG_ML_DISABLED in the -f chain (files %v)",
						lay.name, must, filesTail(files, 6))
				}
				if got.file != lay.wantLast {
					t.Fatalf("layout %s: %s last writer file=%s want %s (value %q)",
						lay.name, must, got.file, lay.wantLast, got.value)
				}
				if got.value != lay.wantValue {
					t.Fatalf("layout %s: %s last writer value=%q want %q (file %s)",
						lay.name, must, got.value, lay.wantValue, got.file)
				}
			}
		})
	}
}

func TestComposeMergeHAPassesSWGMLDisabled(t *testing.T) {
	// Pure-Go merge of HA argv (lib-modules.sh HA list, no pack): host unset/empty → "";
	// host 1 → "1". Requires the shared modules passthrough.
	repo, err := stackenv.FindRepoRoot()
	if err != nil {
		t.Fatal(err)
	}
	install := stackenv.LinkInstallRootForTest(t, repo)
	cmd, err := stackenv.HAComposeCmd(install)
	if err != nil {
		t.Fatal(err)
	}
	files := composeDashFFiles(t, cmd)
	hosts := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"unset", nil, ""},
		{"empty", map[string]string{"SWG_ML_DISABLED": ""}, ""},
		{"one", map[string]string{"SWG_ML_DISABLED": "1"}, "1"},
	}
	for _, h := range hosts {
		t.Run(h.name, func(t *testing.T) {
			merged := mergeComposeEnvByFileOrder(t, install, files, h.env)
			n := 0
			for name, env := range merged {
				if !isPlaneSidecarName(name) {
					continue
				}
				got, ok := env["SWG_ML_DISABLED"]
				if !ok {
					continue
				}
				n++
				if got != h.want {
					t.Fatalf("HA host=%s service=%s SWG_ML_DISABLED=%q want %q", h.name, name, got, h.want)
				}
			}
			if n == 0 {
				t.Fatal("HA merge: no plane sidecar with SWG_ML_DISABLED (passthrough missing?)")
			}
		})
	}
}
