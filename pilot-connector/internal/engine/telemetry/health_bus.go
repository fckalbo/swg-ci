package telemetry

import (
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// HealthBus is an in-process sink the tray can subscribe to.
type HealthBus struct {
	mu        sync.RWMutex
	last      domain.TelemetrySummary
	published bool
	subs      []chan domain.TelemetrySummary
}

func NewHealthBus() *HealthBus {
	return &HealthBus{}
}

func (b *HealthBus) Publish(snapshot domain.TelemetrySummary) {
	b.mu.Lock()
	b.last = snapshot
	b.published = true
	subs := append([]chan domain.TelemetrySummary{}, b.subs...)
	b.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- snapshot:
		default:
		}
	}
}

func (b *HealthBus) Latest() domain.TelemetrySummary {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.last
}

// LatestChecked is Latest, and whether any snapshot was published yet (false: no check has run in
// this service run, so Latest's zero value says nothing about the PC).
func (b *HealthBus) LatestChecked() (domain.TelemetrySummary, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.last, b.published
}

func (b *HealthBus) Subscribe() <-chan domain.TelemetrySummary {
	ch := make(chan domain.TelemetrySummary, 1)
	b.mu.Lock()
	b.subs = append(b.subs, ch)
	b.mu.Unlock()
	return ch
}
