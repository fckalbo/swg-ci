package channels

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// ShareWatcher detects writes under mapped network drives / UNC-looking roots (user-mode).
type ShareWatcher struct {
	OnEvent func(dlp.Event)
}

func NewShareWatcher(on func(dlp.Event)) *ShareWatcher {
	return &ShareWatcher{OnEvent: on}
}

func (w *ShareWatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	seen := map[string]time.Time{}
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.scanMapped(seen)
		}
	}
}

func (w *ShareWatcher) scanMapped(seen map[string]time.Time) {
	// Windows: check Z: style remote; also common user-mapped paths under \\.
	roots := networkRoots()
	for _, root := range roots {
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				if err != nil && strings.Contains(err.Error(), "Access is denied") {
					return filepath.SkipDir
				}
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			if strings.Count(rel, string(os.PathSeparator)) > 4 {
				return nil
			}
			info, err := d.Info()
			if err != nil {
				return nil
			}
			if time.Since(info.ModTime()) > 20*time.Second {
				return nil
			}
			if _, ok := seen[path]; ok {
				return nil
			}
			seen[path] = info.ModTime()
			if w.OnEvent != nil {
				w.OnEvent(dlp.NewFileEvent(path, domain.DestNetworkShare, root, "write"))
			}
			return nil
		})
	}
}
