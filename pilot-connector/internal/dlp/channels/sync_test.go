package channels

import (
	"context"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7 AS-6, F-4: the appliance sends bare sync-folder names (OneDrive, Dropbox, Box). The service
// runs as LocalSystem, so a bare name used as a relative path, or the service's own home folder,
// names nobody's folder. Each name is looked for under each signed-in user's profile, as the CLI
// sensor did (<profile>\<name>, <profile>\Documents\<name>). Profiles here are synthetic folders.

// profiles makes three synthetic profile folders: one, two (each signed in below) and three
// (never signed in), with the sync folders named.
func profiles(t *testing.T) (one, two, three string) {
	t.Helper()
	base := t.TempDir()
	one, two, three = filepath.Join(base, "user.one"), filepath.Join(base, "user.two"), filepath.Join(base, "user.three")
	for _, d := range []string{
		filepath.Join(one, "OneDrive"),
		filepath.Join(one, "Documents", "Dropbox"),
		filepath.Join(two, "OneDrive"),
		filepath.Join(three, "OneDrive"),
	} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	// A file named like a root is not a folder: never watched.
	if err := os.WriteFile(filepath.Join(two, "Box"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	return one, two, three
}

func signedIn(one, two string) []Session {
	return []Session{
		{ID: 2, SID: tSIDOne, Account: tAcctOne, Profile: one, Console: true},
		{ID: 3, SID: tSIDTwo, Account: tAcctTwo, Profile: two},
	}
}

func describe(roots []syncRoot) string {
	var out []string
	for _, r := range roots {
		owner := "-"
		if r.Owner != nil {
			owner = r.Owner.SID[len(r.Owner.SID)-4:]
		}
		out = append(out, r.Path+"|"+r.Label+"|"+owner)
	}
	sort.Strings(out)
	return strings.Join(out, "\n")
}

func TestBareSyncRootsResolveUnderEachSignedInProfile(t *testing.T) {
	one, two, three := profiles(t)
	w := NewSyncWatcher([]string{"OneDrive", "Dropbox", "Box", "NoSuchSync"}, &fakeSessionList{list: signedIn(one, two)}, nil)
	got := describe(w.resolve())
	want := strings.Join([]string{
		filepath.Join(one, "Documents", "Dropbox") + "|Dropbox|1105",
		filepath.Join(one, "OneDrive") + "|OneDrive|1105",
		filepath.Join(two, "OneDrive") + "|OneDrive|1106",
	}, "\n")
	if got != want {
		t.Fatalf("resolved:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(got, three) {
		t.Fatalf("a profile with no session is watched:\n%s", got)
	}
}

// The default list (the appliance named none) is looked for the same way.
func TestDefaultSyncRootsResolveUnderEachProfile(t *testing.T) {
	one, two, _ := profiles(t)
	w := NewSyncWatcher(nil, &fakeSessionList{list: signedIn(one, two)}, nil)
	if got := len(w.resolve()); got != 3 {
		t.Fatalf("default roots resolved to %d folders, want 3:\n%s", got, describe(w.resolve()))
	}
}

// A bare name is never used as a path relative to the service's folder, and the service's own
// home folder is not a profile: with nobody signed in, nothing is watched.
func TestNoSessionNoSyncRoot(t *testing.T) {
	cwd := t.TempDir()
	if err := os.MkdirAll(filepath.Join(cwd, "OneDrive"), 0o700); err != nil {
		t.Fatal(err)
	}
	old, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(cwd); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(old) })
	t.Setenv("HOME", cwd)
	t.Setenv("USERPROFILE", cwd)
	w := NewSyncWatcher([]string{"OneDrive"}, &fakeSessionList{}, nil)
	if got := w.resolve(); len(got) != 0 {
		t.Fatalf("nobody signed in, watched:\n%s", describe(got))
	}
}

// An absolute root is kept only inside a signed-in profile, and names that profile's user.
func TestAbsoluteSyncRootOnlyInsideASignedInProfile(t *testing.T) {
	one, two, three := profiles(t)
	w := NewSyncWatcher([]string{filepath.Join(two, "OneDrive"), filepath.Join(three, "OneDrive")},
		&fakeSessionList{list: signedIn(one, two)}, nil)
	got := describe(w.resolve())
	if got != filepath.Join(two, "OneDrive")+"|OneDrive|1106" {
		t.Fatalf("resolved:\n%s", got)
	}
}

// fakeDirWatch records the roots under watch and lets the test write into one.
type fakeDirWatch struct {
	mu      sync.Mutex
	live    map[string]func(path, action string)
	changed chan struct{}
	fail    map[string]bool
}

func newFakeDirWatch() *fakeDirWatch {
	return &fakeDirWatch{live: map[string]func(string, string){}, changed: make(chan struct{}, 64), fail: map[string]bool{}}
}

func (f *fakeDirWatch) watch(ctx context.Context, root string, on func(path, action string)) error {
	f.mu.Lock()
	if f.fail[root] {
		f.mu.Unlock()
		return os.ErrPermission
	}
	f.live[root] = on
	f.mu.Unlock()
	f.changed <- struct{}{}
	<-ctx.Done()
	f.mu.Lock()
	delete(f.live, root)
	f.mu.Unlock()
	f.changed <- struct{}{}
	return nil
}

func (f *fakeDirWatch) roots() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for r := range f.live {
		out = append(out, r)
	}
	sort.Strings(out)
	return out
}

func (f *fakeDirWatch) waitFor(t *testing.T, want []string) {
	t.Helper()
	sort.Strings(want)
	deadline := time.After(5 * time.Second)
	for {
		if strings.Join(f.roots(), "\n") == strings.Join(want, "\n") {
			return
		}
		select {
		case <-f.changed:
		case <-time.After(20 * time.Millisecond):
		case <-deadline:
			t.Fatalf("watched:\n%s\nwant:\n%s", strings.Join(f.roots(), "\n"), strings.Join(want, "\n"))
		}
	}
}

func (f *fakeDirWatch) write(t *testing.T, root, path string) {
	t.Helper()
	f.mu.Lock()
	on := f.live[root]
	f.mu.Unlock()
	if on == nil {
		t.Fatalf("%s is not watched", root)
	}
	on(path, "write")
}

// Run follows the sessions: a root is watched while its user is signed in, stops when they sign
// out, and a folder that appears later is picked up. A root that does not exist, or that cannot be
// watched, does not hold back the others.
func TestSyncWatcherFollowsSessionsAndNamesTheProfileUser(t *testing.T) {
	one, two, _ := profiles(t)
	sess := &fakeSessionList{list: signedIn(one, two)}
	var mu sync.Mutex
	var writes []FileWrite
	w := NewSyncWatcher([]string{"NoSuchSync", "OneDrive", "Dropbox", "Box"}, sess, func(fw FileWrite) {
		mu.Lock()
		writes = append(writes, fw)
		mu.Unlock()
	})
	fd := newFakeDirWatch()
	fd.fail[filepath.Join(one, "Documents", "Dropbox")] = true // falls back to polling
	polled := make(chan string, 4)
	w.watch = fd.watch
	w.poll = func(ctx context.Context, root string, onPath func(string)) {
		polled <- root
		<-ctx.Done()
	}
	w.Every = 10 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.Run(ctx); close(done) }()
	defer func() {
		cancel()
		<-done
	}()

	fd.waitFor(t, []string{filepath.Join(one, "OneDrive"), filepath.Join(two, "OneDrive")})
	select {
	case r := <-polled:
		if r != filepath.Join(one, "Documents", "Dropbox") {
			t.Fatalf("polled %s", r)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the root that cannot be watched is not polled")
	}

	// A write in user two's OneDrive names user two, the profile's owner.
	f := filepath.Join(two, "OneDrive", "plan.docx")
	if err := os.WriteFile(f, []byte("synthetic"), 0o600); err != nil {
		t.Fatal(err)
	}
	fd.write(t, filepath.Join(two, "OneDrive"), f)
	fd.write(t, filepath.Join(two, "OneDrive"), filepath.Join(two, "OneDrive")) // a folder: ignored
	mu.Lock()
	got := append([]FileWrite(nil), writes...)
	mu.Unlock()
	if len(got) != 1 || got[0].Path != f || got[0].DestClass != domain.DestSyncFolder || got[0].DestLabel != "OneDrive" ||
		got[0].Owner == nil || got[0].Owner.SID != tSIDTwo || got[0].Owner.ID != 3 {
		t.Fatalf("writes %+v", got)
	}

	// User two signs out: their profile is no longer watched.
	sess.set(signedIn(one, two)[:1])
	fd.waitFor(t, []string{filepath.Join(one, "OneDrive")})

	// A Box folder appears in user one's profile: picked up on the next look.
	if err := os.MkdirAll(filepath.Join(one, "Box"), 0o700); err != nil {
		t.Fatal(err)
	}
	fd.waitFor(t, []string{filepath.Join(one, "OneDrive"), filepath.Join(one, "Box")})

	cancel()
	<-done
	fd.waitFor(t, nil)
}

// The path in an activity row hides the profile folder (design §3.4).
func TestProfilePathIsShownAsUSERPROFILE(t *testing.T) {
	prof := filepath.Join(t.TempDir(), "user.one")
	p := filepath.Join(prof, "OneDrive", "plan.docx")
	if got := displayPath(p, prof); got != filepath.Join("%USERPROFILE%", "OneDrive", "plan.docx") {
		t.Fatalf("display %q", got)
	}
	if got := displayPath(p, prof+"x"); got != p {
		t.Fatalf("a different profile rewrote the path: %q", got)
	}
	if got := displayPath(`E:\report.xlsx`, ""); got != `E:\report.xlsx` {
		t.Fatalf("a drive path changed: %q", got)
	}
	if got := displayPath(`C:\Users\User.One\OneDrive\a.txt`, `C:\Users\user.one`); got != `%USERPROFILE%\OneDrive\a.txt` {
		t.Fatalf("windows profile, other case: %q", got)
	}
}

// A sync write through the hub with DLP off: the row names the profile's user with "session",
// the path hides the profile, and no content scan runs.
func TestSyncWriteThroughTheHubIsARowForTheProfileUser(t *testing.T) {
	one, two, _ := profiles(t)
	g := newHubRig(t, signedIn(one, two))
	g.scanForbidden = true
	g.startSource()
	syn := g.only("sync")
	if strings.Join(syn.roots, ",") != strings.Join(DefaultSyncRoots, ",") {
		t.Fatalf("sensor-only sync roots %v, want the defaults %v", syn.roots, DefaultSyncRoots)
	}
	owner := signedIn(one, two)[1]
	syn.onFile(FileWrite{Path: filepath.Join(two, "OneDrive", "plan.docx"), DestClass: domain.DestSyncFolder, DestLabel: "OneDrive", Action: "write", Owner: &owner})
	_, rows, scans, _ := g.got()
	if scans != 0 || len(rows) != 1 {
		t.Fatalf("scans=%d rows=%d", scans, len(rows))
	}
	r := rows[0]
	if r.Kind != "file_sync_write" || r.UserSID != tSIDTwo || r.SessionID != 3 || r.File.UserConfidence != ConfidenceSession ||
		r.File.Path != filepath.Join("%USERPROFILE%", "OneDrive", "plan.docx") || r.File.DestClass != domain.DestSyncFolder {
		t.Fatalf("row %+v file %+v", r, r.File)
	}

	// DLP on with its own roots: the one shared sync watcher follows DLP's list.
	g.dlpOn(domain.DLPPolicy{SyncRoots: []string{"Dropbox"}})
	if got := g.only("sync").roots; strings.Join(got, ",") != "Dropbox" {
		t.Fatalf("roots with DLP on: %v", got)
	}
}
