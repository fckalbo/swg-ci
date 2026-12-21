//go:build !windows && !linux

package channels

import (
	"context"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
)

// RemovableWatcher is a no-op off Windows.
type RemovableWatcher struct {
	OnEvent func(dlp.Event)
}

func NewRemovableWatcher(on func(dlp.Event)) *RemovableWatcher {
	return &RemovableWatcher{OnEvent: on}
}

func (w *RemovableWatcher) Run(ctx context.Context) {
	<-ctx.Done()
}
