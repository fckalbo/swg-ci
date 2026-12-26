package dlp

import (
	"os"
	"path/filepath"
	"testing"
)

// W7 AS-6, F-3: the service runs as LocalSystem in session 0, so its own USERNAME is never the
// person. A service-side file event names the session user it is given, or nobody. The file and
// the names are synthetic.
func TestSessionFileEventNamesTheGivenUserNeverUSERNAME(t *testing.T) {
	t.Setenv("USERNAME", "SERVICE-HOST$")
	p := filepath.Join(t.TempDir(), "report.txt")
	if err := os.WriteFile(p, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	ev := NewSessionFileEvent(p, "usb", "EXAMPLE USB", "write", `EXAMPLE\user.one`, 2)
	if ev.LocalUser != `EXAMPLE\user.one` || ev.SessionID != 2 {
		t.Fatalf("event names %q session %d", ev.LocalUser, ev.SessionID)
	}
	if ev.FileName != "report.txt" || len(ev.FileHash) != 64 || ev.FileSize != int64(len("synthetic")) {
		t.Fatalf("event %+v", ev)
	}
	nobody := NewSessionFileEvent(p, "usb", "EXAMPLE USB", "write", "", 0)
	if nobody.LocalUser != "" || nobody.SessionID != 0 {
		t.Fatalf("no session: event names %q session %d, want nobody", nobody.LocalUser, nobody.SessionID)
	}
	// The CLI's sensor runs in the person's own session: its USERNAME is the person.
	if cli := NewFileEvent(p, "usb", "EXAMPLE USB", "write"); cli.LocalUser != "SERVICE-HOST$" {
		t.Fatalf("NewFileEvent names %q, want the process's USERNAME", cli.LocalUser)
	}
}
