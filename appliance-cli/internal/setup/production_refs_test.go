package setup

import (
	"go/build"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestProductionBuildDoesNotReferenceFixtureSymbols(t *testing.T) {
	pkg, err := build.Import("github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/setup", "", build.FindOnly)
	if err != nil {
		t.Fatal(err)
	}
	dir := pkg.Dir
	forbidden := []string{"GoldenDraft", "GoldenHardware", "FakeProbe"}
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		s := string(data)
		for _, sym := range forbidden {
			if strings.Contains(s, sym) {
				t.Errorf("%s references %s", filepath.Base(path), sym)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
