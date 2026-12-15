package ca

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// W4-CA acceptance 5: install+verify must accept Amastan Appliance CA (and still Pilot).
// Source contract until the product change lands — these fail on programme tip.
func TestW4CAVerifiersMentionAmastanApplianceCA(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	dir := filepath.Dir(thisFile)
	files := []string{
		"install_linux.go",
		"verify_linux.go",
		"verify_darwin.go",
		"verify_windows.go",
	}
	for _, name := range files {
		raw, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		text := string(raw)
		if !strings.Contains(text, "Amastan Appliance CA") && !strings.Contains(text, "Amastan Appliance") {
			t.Errorf("%s: must accept Amastan Appliance CA during dual-CA transition", name)
		}
	}
}

func TestW4CALinuxNSSNicknameNotPilotOnly(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("no caller")
	}
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(thisFile), "install_linux.go"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if strings.Contains(text, `"AI-SWG Pilot CA"`) && !strings.Contains(text, "Amastan Appliance CA") {
		t.Fatal("install_linux.go NSS nickname is Pilot-only; must also handle Amastan Appliance CA")
	}
}
