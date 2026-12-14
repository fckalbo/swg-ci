package channels

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// SyncWatcher monitors configured cloud-sync roots with directory notifications / poll.
type SyncWatcher struct {
	Roots   []string
	OnEvent func(dlp.Event)
}

func NewSyncWatcher(roots []string, on func(dlp.Event)) *SyncWatcher {
	if len(roots) == 0 {
		home, _ := os.UserHomeDir()
		docs := filepath.Join(home, "Documents")
		roots = []string{
			filepath.Join(home, "OneDrive"),
			filepath.Join(home, "Dropbox"),
			filepath.Join(home, "Box"),
			filepath.Join(home, "Google Drive"),
			filepath.Join(docs, "OneDrive"),
		}
	}
	return &SyncWatcher{Roots: roots, OnEvent: on}
}

func (w *SyncWatcher) Run(ctx context.Context) {
	for _, root := range w.Roots {
		root := root
		go w.watchOne(ctx, root)
	}
	<-ctx.Done()
}

func (w *SyncWatcher) watchOne(ctx context.Context, root string) {
	if st, err := os.Stat(root); err != nil || !st.IsDir() {
		// Wait until folder appears (user installs OneDrive later).
		ticker := time.NewTicker(15 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if st, err := os.Stat(root); err == nil && st.IsDir() {
					goto watch
				}
			}
		}
	}
watch:
	if err := watchReadDirectoryChanges(ctx, root, func(path, action string) {
		if w.OnEvent == nil {
			return
		}
		if st, err := os.Stat(path); err != nil || st.IsDir() {
			return
		}
		w.OnEvent(dlp.NewFileEvent(path, domain.DestSyncFolder, filepath.Base(root), action))
	}); err != nil {
		pollNewFiles(ctx, root, domain.DestSyncFolder, filepath.Base(root), w.OnEvent)
	}
}
