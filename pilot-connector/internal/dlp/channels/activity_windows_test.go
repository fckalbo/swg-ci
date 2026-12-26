//go:build windows

package channels

import (
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 AS-6 (Windows only; compiled by GOOS=windows go vet, run on a Windows PC): the removable
// watcher hands a write to the hub before anything reads the file, so the hub alone decides
// whether the DLP scan runs.
func TestRemovableWatcherHandsWritesToTheHub(t *testing.T) {
	if !removableReportsWrites {
		t.Fatal("the Windows removable watcher must report writes to the hub")
	}
	w := NewRemovableWatcher(nil)
	var got []FileWrite
	attachFileHook(w, func(fw FileWrite) { got = append(got, fw) })
	if w.OnFile == nil {
		t.Fatal("attachFileHook did not set OnFile")
	}
	w.OnFile(`E:\report.xlsx`, domain.DestUSB, "EXAMPLE USB", "write")
	if len(got) != 1 || got[0].Path != `E:\report.xlsx` || got[0].Owner != nil || got[0].DestClass != domain.DestUSB {
		t.Fatalf("writes %+v", got)
	}
}

// The session list never holds session 0 or a service account (run as SYSTEM on a PC).
func TestSystemSessionsAreOnlyPeople(t *testing.T) {
	l := SystemSessions()
	if l == nil {
		t.Fatal("no session list on Windows")
	}
	for _, s := range l.Sessions() {
		if s.ID <= 0 || !personSID(s.SID) {
			t.Fatalf("session %+v is not a person's", s)
		}
	}
}
