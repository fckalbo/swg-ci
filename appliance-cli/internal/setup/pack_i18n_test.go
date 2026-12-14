package setup

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	"gopkg.in/yaml.v3"
)

func TestEveryPackHasI18nKeys(t *testing.T) {
	langs := []ui.Lang{ui.LangEN, ui.LangFR}
	for _, lang := range langs {
		cat, err := ui.LoadCatalog(lang)
		if err != nil {
			t.Fatal(err)
		}
		for _, p := range Packs() {
			failKey := "pack.fail." + string(p.ID)
			blurbKey := "pack.blurb." + string(p.ID)
			if cat.T(failKey) == failKey {
				t.Fatalf("%s missing %s", lang, failKey)
			}
			if cat.T(blurbKey) == blurbKey {
				t.Fatalf("%s missing %s", lang, blurbKey)
			}
		}
	}
	arRaw, err := os.ReadFile(filepath.Join("..", "ui", "i18n", "ar.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	var ar map[string]string
	if err := yaml.Unmarshal(arRaw, &ar); err != nil {
		t.Fatal(err)
	}
	for _, p := range Packs() {
		for _, prefix := range []string{"pack.fail.", "pack.blurb."} {
			key := prefix + string(p.ID)
			if ar[key] == "" && prefix == "pack.fail." {
				t.Fatalf("ar missing %s", key)
			}
			if ar[key] == "" && prefix == "pack.blurb." {
				t.Fatalf("ar missing %s", key)
			}
		}
	}
}
