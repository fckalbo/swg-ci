//go:build linux

package linuxagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Round 3 (core and pack reviews, P3): the preseeded /etc/amastan-agent/enrol-code must be root's
// as well as mode 0600. The mode alone let a 0600 file another user dropped there (a mis-set
// /etc/amastan-agent) be spent by root. The tests run as a user, so the owner rule is set to the
// root service's (uid 0 only), as the pin tests do for the bundle files.
func TestPreseedRefusesACodeFileNotOwnedByRoot(t *testing.T) {
	g, pre := preseedRig(t)
	old := preseedOwnerOK
	t.Cleanup(func() { preseedOwnerOK = old })
	preseedOwnerOK = func(uid uint32) bool { return uid == 0 } // as in the root service

	code, out := run(t, "", "enroll", "--preseed", pre)
	if code == 0 {
		t.Fatalf("a code file not owned by root was used:\n%s", out)
	}
	if g.box.count() != 0 {
		t.Fatal("the code was sent")
	}
	if !strings.Contains(out, "root") || strings.Contains(out, testCode) {
		t.Fatalf("say the file must be root's, never print the code:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(pre, PreseedCodeFile)); err != nil {
		t.Fatalf("a refused code file is kept for the administrator to fix: %v", err)
	}
	assertNothingSaved(t)

	// The same file given by hand (--code-file, an administrator's own file) keeps the mode rule
	// only: the owner rule is for the unattended preseed.
	g2 := newEnrolRig(t, "", "")
	if code, out := run(t, "", "enroll", "--server", g2.box.srv.URL, "--code-file", g2.codeFile, "--bundle", g2.bundleDir); code != 0 {
		t.Fatalf("--code-file with the caller's own 0600 file: exit %d\n%s", code, out)
	}
}
