package console

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// F-110: the customer console must expose or describe the supported address-change path.
func TestConsolePointsToAddressChangePath(t *testing.T) {
	_, thisFile, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("caller")
	}
	dir := filepath.Dir(thisFile)
	var joined strings.Builder
	for _, name := range []string{"support.go", "menu.go", "render.go", "model.go"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		joined.Write(b)
		joined.WriteByte('\n')
	}
	text := strings.ToLower(joined.String())
	if !strings.Contains(text, "change-mgmt-address") &&
		!strings.Contains(text, "change-data-address") &&
		!strings.Contains(text, "change the management") &&
		!strings.Contains(text, "change the data") {
		t.Fatal("console must expose or describe change-mgmt-address / change-data-address")
	}
}
