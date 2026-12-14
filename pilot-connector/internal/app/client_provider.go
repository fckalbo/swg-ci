package app

import (
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

// ClientProvider owns the live sidecar HTTP client. All callers use Get/Live.
type ClientProvider struct {
	mu sync.Mutex
	c  *controlplane.Client
}

func NewClientProvider(c *controlplane.Client) *ClientProvider {
	return &ClientProvider{c: c}
}

// Get implements ports.PolicyGetter.
func (p *ClientProvider) Get() ports.PolicyClient {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.c == nil {
		return nil
	}
	return p.c
}

// Live returns the concrete client for DownloadPackage / RequestSoftware / ProbeStatus.
func (p *ClientProvider) Live() *controlplane.Client {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.c
}

// Swap replaces the live client and returns the previous one.
func (p *ClientProvider) Swap(next *controlplane.Client) *controlplane.Client {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	prev := p.c
	p.c = next
	return prev
}
