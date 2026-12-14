package pin_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin/pintest"
)

func TestFromBundleDirRefusesWorldWritableBundleFiles(t *testing.T) {
	dir := t.TempDir()
	pintest.New(t, dir)
	path := filepath.Join(dir, pin.BundleBoxKeyFile)
	if err := os.Chmod(path, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := pin.FromBundleDir(dir, pin.SourceAgentUpdate); err == nil {
		t.Fatal("expected refusal when bundle key is world-writable")
	}
}
