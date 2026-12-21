package dlp

import (
	"context"
	"log"
	"strings"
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
	if err := dlp.AppendSpoolV2(id.DeviceToken, ev); err != nil {
		log.Printf("dlp spool append: %v", err)
	}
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

// QuarantinedCount is the number of spooled records kept aside because they could not be opened
// (AG-01). The ack, the heartbeat and the pipe health report it.
func (e *Engine) QuarantinedCount(ctx context.Context) (int, error) {
	_ = ctx
	return dlp.QuarantineCount()
}

// MigrateSpool moves a spool written under the token-derived key of earlier agents to the device
// spool key. Reconcile calls it with the current token before renewing it (AG-01).
func (e *Engine) MigrateSpool(deviceToken string) error {
	return dlp.MigrateSpool(deviceToken)
}

func (e *Engine) Flush(ctx context.Context, deviceToken string) (int, error) {
	client := e.policyClient()
	if client == nil {
		n, err := dlp.FlushFromState()
		return n, err
	}
	resp, sent, err := e.send(ctx, client, deviceToken)
	if err != nil || !sent {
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
			if a.Justified && a.Justification != "" {
				// The reason itself is not logged (it is the user's words); the appliance stores it.
				if err := client.PostDLPJustify(ctx, deviceToken, a.CorrelationID, a.Justification); err != nil {
					log.Printf("dlp justify post failed corr=%s len=%d: %s", a.CorrelationID, len(a.Justification), errWithoutBody(err))
				}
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

	return resp.Accepted, nil
}

// send posts the spool and removes what was accepted, under the PC-wide flush lock (one flush at
// a time with the CLI; ErrFlushBusy otherwise). The lock is released before the justify prompts,
// which can wait minutes.
func (e *Engine) send(ctx context.Context, client ports.PolicyClient, deviceToken string) (domain.DLPEventsResponse, bool, error) {
	unlock, err := dlp.LockFlush()
	if err != nil {
		return domain.DLPEventsResponse{}, false, err
	}
	defer unlock()
	snap, err := dlp.SnapshotSpool(deviceToken)
	if err != nil {
		return domain.DLPEventsResponse{}, false, err
	}
	if len(snap.Events) == 0 {
		return domain.DLPEventsResponse{}, false, nil
	}
	domainEvents := make([]domain.DLPEvent, 0, len(snap.Events))
	for _, ev := range snap.Events {
		domainEvents = append(domainEvents, ev.ToDomain())
	}
	resp, err := client.PostDLPEventsFull(ctx, deviceToken, domainEvents)
	if err != nil {
		return domain.DLPEventsResponse{}, false, err
	}
	// AG-02: remove only what was sent, now that the appliance accepted it. Events the sensors
	// record during the post or the justify prompts stay for the next flush.
	if err := dlp.CommitSpool(snap); err != nil {
		log.Printf("dlp spool commit: %v", err)
	}
	return resp, true, nil
}

// QuarantineDroppedCount is how many quarantined records were dropped (quarantine full, or not
// writable). Reported next to QuarantinedCount.
func (e *Engine) QuarantineDroppedCount(ctx context.Context) (int, error) {
	_ = ctx
	return dlp.QuarantineDroppedCount()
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

// errWithoutBody drops the response body from a control-plane error ("HTTP 422: {...}"): a
// validation answer can echo the posted reason, which must not reach the agent log.
func errWithoutBody(err error) string {
	msg := err.Error()
	if strings.HasPrefix(msg, "HTTP ") {
		if i := strings.IndexByte(msg, ':'); i > 0 {
			return msg[:i]
		}
	}
	return msg
}
