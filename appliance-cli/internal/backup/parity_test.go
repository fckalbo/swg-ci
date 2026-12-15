package backup

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func parityFixturesDir(t *testing.T) string {
	t.Helper()
	wd, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for d := wd; ; d = filepath.Dir(d) {
		candidate := filepath.Join(d, "sidecar", "tests", "fixtures", "backup_verify_parity")
		if st, err := os.Stat(candidate); err == nil && st.IsDir() {
			return candidate
		}
		if filepath.Dir(d) == d {
			t.Fatal("parity fixtures dir not found")
		}
	}
}

// Dir-mode verify is not shipped: Options has no Dir field, and release sources must not
// contain verifyFixture / createFixture / gzip-magic pre-check. Parity fixtures exercise the
// API verifier in sidecar/tests/test_backup_verify_parity_w4b.py.
func TestDirModeNotShippedInReleasePackage(t *testing.T) {
	if _, ok := reflect.TypeOf(Options{}).FieldByName("Dir"); ok {
		t.Fatal("Options.Dir must not exist in release builds (dir-mode unshipped)")
	}

	srcDir := "."
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	bannedFuncs := map[string]bool{
		"verifyFixture":              true,
		"createFixture":              true,
		"validateAIGuardPolicy":      true,
		"verifyPayloadSchemaAndHash": true,
		"decompressGzipLimited":      true,
	}
	for _, ent := range entries {
		name := ent.Name()
		if ent.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, filepath.Join(srcDir, name), nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		for _, decl := range file.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Name == nil {
				continue
			}
			if bannedFuncs[fn.Name.Name] {
				t.Errorf("%s defines %s — dir-mode helpers must stay out of release builds", name, fn.Name.Name)
			}
		}
		raw, err := os.ReadFile(filepath.Join(srcDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if bytesContainsGzipMagicCheck(raw) {
			t.Errorf("%s still has gzip-magic pre-check; drop it with dir-mode (P3)", name)
		}
	}

	// Fixtures required by round 7 must still exist for the API verifier.
	dir := parityFixturesDir(t)
	for _, name := range []string{
		"oversize_compressed.bin",
		"ai_guard_bad_keyword_id.json",
		"ai_guard_bad_fail_mode.json",
		"ai_guard_bad_warn_level.json",
		"ai_guard_bad_exceptions.json",
		"gzip_magic_only.bin",
		"manifest.json",
	} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("missing parity fixture %s: %v", name, err)
		}
	}
}

func bytesContainsGzipMagicCheck(raw []byte) bool {
	s := string(raw)
	return strings.Contains(s, "0x1f") && strings.Contains(s, "0x8b") && strings.Contains(s, "not a gzip")
}
