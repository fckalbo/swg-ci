package channels

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// pollPaths is the fallback when a folder cannot be watched: every interval it walks root (at most
// six levels down) and reports each file changed in the last 30 s, once. It reads names and
// times only, never a file's content: the hub decides what is read.
func pollPaths(ctx context.Context, root string, every time.Duration, onPath func(path string)) {
	seen := map[string]time.Time{}
	ticker := time.NewTicker(every)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
				if err != nil || d.IsDir() {
					return nil
				}
				rel, _ := filepath.Rel(root, path)
				if strings.Count(rel, string(os.PathSeparator)) > 6 {
					return nil
				}
				info, err := d.Info()
				if err != nil || time.Since(info.ModTime()) > 30*time.Second {
					return nil
				}
				if t, ok := seen[path]; ok && t.Equal(info.ModTime()) {
					return nil
				}
				seen[path] = info.ModTime()
				onPath(path)
				return nil
			})
		}
	}
}
