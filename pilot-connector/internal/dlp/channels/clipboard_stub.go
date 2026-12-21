//go:build !windows && !linux

package channels

import (
	"context"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
)

type ClipboardWatcher struct {
	OnEvent func(dlp.Event)
	Enforce bool
}

func NewClipboardWatcher(on func(dlp.Event), enforce bool) *ClipboardWatcher {
	return &ClipboardWatcher{OnEvent: on, Enforce: enforce}
}

func (w *ClipboardWatcher) Run(ctx context.Context) { <-ctx.Done() }
