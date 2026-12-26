//go:build !windows && !linux

package channels

import (
	"context"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
)

type ClipboardWatcher struct {
	OnEvent func(dlp.Event)
}

func NewClipboardWatcher(on func(dlp.Event)) *ClipboardWatcher {
	return &ClipboardWatcher{OnEvent: on}
}

func (w *ClipboardWatcher) Run(ctx context.Context) { <-ctx.Done() }
