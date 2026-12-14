package dlp

import (
	"context"
	"log"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/channels"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/decision"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
)

// Engine owns service-side channel hub, spool v2, flush, and decision application.
type Engine struct {
	mu                sync.Mutex
	hub               *channels.Hub
	running           bool
	store             *identity.Store
	clients           ports.PolicyGetter
	runtime           *decision.Runtime
	policy            domain.DLPPolicy
	Prompt            decision.PromptFunc
	OnDecisionApplied func([]decision.Applied)
}

func NewEngine(store *identity.Store, clients ports.PolicyGetter) *Engine {
	e := &Engine{store: store, clients: clients}
	e.runtime = decision.New(nil)
	e.hub = channels.NewHub(e.onChannelEvent)
	return e
}

// SetPrompt wires tray justify prompts (via IPC from app).
func (e *Engine) SetPrompt(p decision.PromptFunc) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Prompt = p
	e.runtime = decision.New(p)
}

func (e *Engine) onChannelEvent(ev dlp.Event) {
	id, err := e.store.Load(context.Background())
	if err != nil || id.DeviceToken == "" {
		return
	}
	if !channels.ChannelEnabled(e.policy, ev.DestClass) {
		return
	}
	// Offline local matrix hint when enforce without round-trip.
	if e.policy.Enforce && ev.Label != "" {
		action := decision.LocalMatrixAction(e.policy.Matrix, ev.Label, "endpoint", true)
		if action == "block" {
			log.Printf("dlp local BLOCK dest=%s path=%s", ev.DestClass, ev.Path)
		}
	}
	_ = dlp.AppendSpoolV2(id.DeviceToken, ev)
}

func (e *Engine) SpoolDepth(ctx context.Context) (int, error) {
	_ = ctx
	id, err := e.store.Load(ctx)
	if err != nil {
		return 0, err
	}
	if id.DeviceToken == "" {
		return 0, nil
	}
	events, err := dlp.LoadSpoolV2(id.DeviceToken)
	if err != nil {
		return 0, err
	}
	return len(events), nil
}

func (e *Engine) Flush(ctx context.Context, deviceToken string) (int, error) {
	events, err := dlp.LoadSpoolV2(deviceToken)
	if err != nil {
		return 0, err
	}
	if len(events) == 0 {
		return 0, nil
	}
	domainEvents := make([]domain.DLPEvent, 0, len(events))
	for _, ev := range events {
		domainEvents = append(domainEvents, ev.ToDomain())
	}

	client := e.policyClient()
	if client == nil {
		n, err := dlp.FlushFromState()
		return n, err
	}

	resp, err := client.PostDLPEventsFull(ctx, deviceToken, domainEvents)
	if err != nil {
		return 0, err
	}

	e.mu.Lock()
	enforce := e.policy.Enforce
	rt := e.runtime
	e.mu.Unlock()
	if rt != nil && len(resp.Decisions) > 0 {
		applied := rt.ApplyDecisions(ctx, resp.Decisions, enforce)
		outcomes := make([]domain.DLPDecisionOutcome, 0, len(applied))
		for _, a := range applied {
			if len(a.CorrelationID) < 8 {
				continue
			}
			if a.Justified {
				_ = client.PostDLPJustify(ctx, deviceToken, a.CorrelationID, "user_justified")
			}
			la := decision.LocalAction(a)
			errNote := ""
			if la == "blocked" {
				errNote = a.Note
			}
			outcomes = append(outcomes, domain.DLPDecisionOutcome{
				CorrelationID: a.CorrelationID,
				LocalAction:   la,
				Error:         errNote,
			})
		}
		if len(outcomes) > 0 {
			_ = client.PostDLPDecisionOutcomes(ctx, deviceToken, outcomes)
		}
		if e.OnDecisionApplied != nil {
			e.OnDecisionApplied(applied)
		}
	}

	_ = dlp.ClearSpoolV2()
	return resp.Accepted, nil
}

func (e *Engine) StartSensors(ctx context.Context, policy domain.DLPPolicy) error {
	e.mu.Lock()
	e.policy = policy
	e.mu.Unlock()
	if !policy.Visibility {
		e.StopSensors(ctx)
		return nil
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.running {
		return nil
	}
	if err := e.hub.Start(ctx, policy); err != nil {
		return err
	}
	e.running = true
	return nil
}

func (e *Engine) policyClient() ports.PolicyClient {
	if e == nil || e.clients == nil {
		return nil
	}
	return e.clients.Get()
}

func (e *Engine) StopSensors(ctx context.Context) error {
	_ = ctx
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.hub != nil {
		e.hub.Stop()
	}
	e.running = false
	return nil
}

// IngestSessionEvent accepts clipboard/print events forwarded from the tray via IPC.
func (e *Engine) IngestSessionEvent(ev dlp.Event) {
	e.onChannelEvent(ev)
}
