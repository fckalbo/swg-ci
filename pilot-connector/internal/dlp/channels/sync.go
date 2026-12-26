package channels

import (
	"context"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// DefaultSyncRoots are the sync folders looked for when the appliance names none.
var DefaultSyncRoots = []string{"OneDrive", "Dropbox", "Box", "Google Drive"}

// syncResolveEvery: how often the roots are looked for again (a sign-in, a sign-out, a sync
// client installed later).
const syncResolveEvery = 15 * time.Second

// SyncWatcher monitors cloud-sync folders with directory notifications, else a poll.
//
// F-4 (W7 AS-6): the appliance sends bare folder names (OneDrive, Dropbox, Box) and the service
// runs as LocalSystem, so each name is looked for under each signed-in user's profile folder, as
// the CLI sensor did: <profile>\<name> and <profile>\Documents\<name>. The roots are looked for
// again every 15 s, so they follow sign-ins and sign-outs; a user's profile is never watched while
// that user has no session. A name that is found nowhere does not hold back the others.
type SyncWatcher struct {
	Roots    []string // folder names, or absolute folders
	OnFile   func(FileWrite)
	Sessions SessionLister // nil: the process's own home folder (a sensor in the person's session)
	Every    time.Duration

	watch func(ctx context.Context, root string, onFile func(path, action string)) error
	poll  func(ctx context.Context, root string, onPath func(path string))
	home  func() (string, error)
}

// syncRoot is one folder under watch and the user whose profile holds it.
type syncRoot struct {
	Path  string
	Label string
	Owner *Session
}

func NewSyncWatcher(roots []string, sessions SessionLister, on func(FileWrite)) *SyncWatcher {
	if len(roots) == 0 {
		roots = DefaultSyncRoots
	}
	return &SyncWatcher{
		Roots:    roots,
		OnFile:   on,
		Sessions: sessions,
		Every:    syncResolveEvery,
		watch:    watchReadDirectoryChanges,
		poll: func(ctx context.Context, root string, onPath func(string)) {
			pollPaths(ctx, root, 5*time.Second, onPath)
		},
		home: os.UserHomeDir,
	}
}

func (w *SyncWatcher) Run(ctx context.Context) {
	every := w.Every
	if every <= 0 {
		every = syncResolveEvery
	}
	type watched struct {
		owner  string
		cancel context.CancelFunc
	}
	live := map[string]watched{}
	apply := func() {
		next := map[string]syncRoot{}
		for _, r := range w.resolve() {
			next[r.Path] = r
		}
		for p, cur := range live {
			if r, ok := next[p]; !ok || ownerKey(r.Owner) != cur.owner {
				cur.cancel()
				delete(live, p)
			}
		}
		for p, r := range next {
			if _, ok := live[p]; ok {
				continue
			}
			cctx, cancel := context.WithCancel(ctx)
			live[p] = watched{owner: ownerKey(r.Owner), cancel: cancel}
			go w.watchOne(cctx, r)
		}
	}
	apply()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			for _, cur := range live {
				cur.cancel()
			}
			return
		case <-t.C:
			apply()
		}
	}
}

func ownerKey(s *Session) string {
	if s == nil {
		return ""
	}
	return strings.ToUpper(s.SID) + "|" + strconv.Itoa(s.ID) + "|" + s.Profile
}

// resolve lists the existing root folders: each name under each signed-in profile.
func (w *SyncWatcher) resolve() []syncRoot {
	type base struct {
		dir   string
		owner *Session
	}
	var bases []base
	if w.Sessions == nil {
		if home, err := w.home(); err == nil && home != "" {
			bases = append(bases, base{dir: home})
		}
	} else {
		seen := map[string]bool{}
		for _, s := range people(w.Sessions.Sessions()) {
			s := s
			if s.Profile == "" || seen[strings.ToLower(s.Profile)] {
				continue // one user in two sessions: the first (lowest id) owns the folder
			}
			seen[strings.ToLower(s.Profile)] = true
			bases = append(bases, base{dir: s.Profile, owner: &s})
		}
	}
	var out []syncRoot
	seen := map[string]bool{}
	add := func(path, label string, owner *Session) {
		key := strings.ToLower(filepath.Clean(path))
		if seen[key] || !isDir(path) {
			return
		}
		seen[key] = true
		out = append(out, syncRoot{Path: path, Label: label, Owner: owner})
	}
	for _, name := range w.Roots {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		if filepath.IsAbs(name) {
			// Absolute: kept only inside a signed-in profile (never another user's folder while
			// they have no session), or as given when there is no session list.
			if w.Sessions == nil {
				add(name, filepath.Base(name), nil)
				continue
			}
			for _, b := range bases {
				if displayPath(name, b.dir) != name {
					add(name, filepath.Base(name), b.owner)
				}
			}
			continue
		}
		for _, b := range bases {
			add(filepath.Join(b.dir, name), filepath.Base(name), b.owner)
			add(filepath.Join(b.dir, "Documents", name), filepath.Base(name), b.owner)
		}
	}
	return out
}

func isDir(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

func (w *SyncWatcher) watchOne(ctx context.Context, r syncRoot) {
	on := func(path, action string) {
		if w.OnFile == nil {
			return
		}
		if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
			return
		}
		w.OnFile(FileWrite{Path: path, DestClass: domain.DestSyncFolder, DestLabel: r.Label, Action: action, Owner: r.Owner})
	}
	if err := w.watch(ctx, r.Path, on); err != nil && ctx.Err() == nil {
		log.Printf("swg-agent dlp sync: cannot watch %s (%v); polling it", r.Label, err)
		w.poll(ctx, r.Path, func(p string) { on(p, "write") })
	}
}
