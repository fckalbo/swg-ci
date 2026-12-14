package telemetry

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Journal is an append-only JSONL action log for support/debugging.
type Journal struct {
	mu   sync.Mutex
	Path string
}

func NewJournal() *Journal {
	return &Journal{Path: filepath.Join(state.Dir(), "action-journal.jsonl")}
}

func (j *Journal) Append(ctx context.Context, result domain.ActionResult) error {
	_ = ctx
	j.mu.Lock()
	defer j.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(j.Path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(j.Path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	return enc.Encode(result)
}
