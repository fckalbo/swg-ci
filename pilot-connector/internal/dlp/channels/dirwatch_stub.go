//go:build !windows

package channels

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
)

func watchReadDirectoryChanges(ctx context.Context, root string, onFile func(path, action string)) error {
	return errNoDirWatch
}

var errNoDirWatch = errString("ReadDirectoryChangesW unavailable")

type errString string

func (e errString) Error() string { return string(e) }

func pollNewFiles(ctx context.Context, root, destClass, label string, on func(dlp.Event)) {
	seen := map[string]time.Time{}
	ticker := time.NewTicker(5 * time.Second)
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
				if err != nil {
					return nil
				}
				if time.Since(info.ModTime()) > 30*time.Second {
					return nil
				}
				if _, ok := seen[path]; ok {
					return nil
				}
				seen[path] = info.ModTime()
				if on != nil {
					on(dlp.NewFileEvent(path, destClass, label, "write"))
				}
				return nil
			})
		}
	}
}
