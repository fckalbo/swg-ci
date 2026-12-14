package channels

import (
	"context"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// EventHandler receives channel events.
type EventHandler func(ev dlp.Event)

// Hub starts/stops Day-1 channel watchers owned by the service.
type Hub struct {
	mu      sync.Mutex
	running bool
	cancel  context.CancelFunc
	onEvent EventHandler
	policy  domain.DLPPolicy

	removable *RemovableWatcher
	sync      *SyncWatcher
	share     *ShareWatcher
}

func NewHub(onEvent EventHandler) *Hub {
	return &Hub{onEvent: onEvent}
}

func (h *Hub) Start(ctx context.Context, policy domain.DLPPolicy) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.running {
		return nil
	}
	if !policy.Visibility {
		return nil
	}
	cctx, cancel := context.WithCancel(ctx)
	h.cancel = cancel
	h.policy = policy

	emit := func(ev dlp.Event) {
		if h.onEvent != nil {
			h.onEvent(ev)
		}
	}

	h.removable = NewRemovableWatcher(emit)
	h.sync = NewSyncWatcher(policy.SyncRoots, emit)
	h.share = NewShareWatcher(emit)

	go h.removable.Run(cctx)
	go h.sync.Run(cctx)
	go h.share.Run(cctx)

	h.running = true
	return nil
}

func (h *Hub) Stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.cancel != nil {
		h.cancel()
	}
	h.running = false
}

func (h *Hub) Running() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.running
}

// ChannelEnabled returns whether a dest_class should emit (default on when visibility).
func ChannelEnabled(policy domain.DLPPolicy, destClass string) bool {
	if !policy.Visibility {
		return false
	}
	if policy.Channels == nil {
		return true
	}
	mode, ok := policy.Channels[destClass]
	if !ok {
		return true
	}
	return mode != "off"
}
