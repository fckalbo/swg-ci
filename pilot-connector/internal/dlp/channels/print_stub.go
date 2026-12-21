//go:build !windows && !linux

package channels

import (
	"context"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
)

type PrintWatcher struct {
	OnEvent func(dlp.Event)
}

func NewPrintWatcher(on func(dlp.Event)) *PrintWatcher {
	return &PrintWatcher{OnEvent: on}
}

func (w *PrintWatcher) Run(ctx context.Context) { <-ctx.Done() }
