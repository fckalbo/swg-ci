package channels

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/content"
)

// W10 A25 in W7 AS-7 (CTO Q8): the tray no longer clears the clipboard (the hidden local enforce
// switch is gone), and the clipboard text is scanned in memory, never written to a temporary file.
// The Windows watcher calls content.ScanText, the function these tests run on Linux. The test PAN
// is the well-known synthetic test card number, not anyone's card.

const testPAN = "card 4111111111111111 for the trip"

func TestClipboardTextScanWritesNoFile(t *testing.T) {
	tmp := t.TempDir()
	for _, k := range []string{"TMPDIR", "TMP", "TEMP"} {
		t.Setenv(k, tmp)
	}
	hits := content.ScanText(testPAN, clipboardScanBytes)
	entries, err := os.ReadDir(tmp)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("scanning clipboard text wrote %d file(s) under the temp folder", len(entries))
	}
	// The same hits as before: the old Windows path wrote the text to a file and ran ScanFileText.
	before := filepath.Join(t.TempDir(), "swg-clip-1.txt")
	if err := os.WriteFile(before, []byte(testPAN), 0o600); err != nil {
		t.Fatal(err)
	}
	if old := content.ScanFileText(before, clipboardScanBytes); !reflect.DeepEqual(hits, old) || len(hits) != 1 || hits[0].Signal != "pci_pan" {
		t.Fatalf("in memory %+v, from a file before %+v", hits, old)
	}
	if sig, label := content.PrimaryHit(hits); sig != "pci_pan" || label != "Confidential" {
		t.Fatalf("primary hit %s %s", sig, label)
	}
	if clipboardScanBytes != 64*1024 {
		t.Fatalf("scan limit %d, was 64 KiB", clipboardScanBytes)
	}
}

// The Windows watcher (compiled only for Windows, read here as source): no clipboard clear, no
// enforce switch, no temporary file, and the in-memory scan.
func TestWindowsClipboardWatcherHasNoClearAndNoTempFile(t *testing.T) {
	raw, err := os.ReadFile("clipboard_windows.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, bad := range []string{"EmptyClipboard", "clearClipboard", "SetClipboardData", "Enforce", "enforce",
		"CreateTemp", "os.Create", "WriteFile", "WriteString", "ScanFileText", "os.Remove", "Getenv(\"SWG_"} {
		if strings.Contains(src, bad) {
			t.Errorf("clipboard_windows.go contains %q", bad)
		}
	}
	if !strings.Contains(src, "content.ScanText(") {
		t.Error("clipboard_windows.go does not scan the text in memory (content.ScanText)")
	}
}

// The hidden local enforce switch is gone from the whole agent.
func TestNoHiddenDLPEnforceSwitchInTheAgent(t *testing.T) {
	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("%s is not pilot-connector/: %v", root, err)
	}
	name := "SWG_DLP_" + "ENFORCE"
	var bad []string
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if strings.Contains(string(b), name) {
			rel, _ := filepath.Rel(root, path)
			bad = append(bad, rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(bad) > 0 {
		t.Fatalf("%s still appears in %v", name, bad)
	}
}
