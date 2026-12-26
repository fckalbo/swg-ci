package ports

import (
	"context"
	"encoding/json"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// PolicyClient pulls DesiredState and reports acknowledgements.
type PolicyClient interface {
	FetchDesiredState(ctx context.Context, deviceToken string) (domain.DesiredState, error)
	AckDesiredState(ctx context.Context, deviceToken string, summary domain.TelemetrySummary) error
	Heartbeat(ctx context.Context, deviceToken string, summary domain.TelemetrySummary) error
	PostDLPEvents(ctx context.Context, deviceToken string, events []domain.DLPEvent) (int, error)
	PostDLPEventsFull(ctx context.Context, deviceToken string, events []domain.DLPEvent) (domain.DLPEventsResponse, error)
	PostDLPJustify(ctx context.Context, deviceToken string, correlationID, justification string) error
	PostDLPDecisionOutcomes(ctx context.Context, deviceToken string, outcomes []domain.DLPDecisionOutcome) error
}

// ActivityPoster posts one batch of endpoint activity rows (W7 AS-4). Only the HTTPS control-plane
// client implements it; the reconciler flushes through nothing else.
type ActivityPoster interface {
	PostActivityEvents(ctx context.Context, deviceToken string, batch domain.ActivityBatch) (domain.ActivityAnswer, error)
}

// ActivitySensor is the endpoint activity sensor (internal/activity). Apply reads the desired
// state's activity block each tick (authenticated: it came over the pinned HTTPS channel) and
// reports the state for the heartbeat; Flush sends unsent rows after a good report.
type ActivitySensor interface {
	Apply(ctx context.Context, raw json.RawMessage, authenticated bool) domain.ActivityReport
	Flush(ctx context.Context, post ActivityPoster, deviceToken string) error
}

// PolicyGetter is the live control-plane client. Reconcile must not cache the pointer.
type PolicyGetter interface {
	Get() PolicyClient
}

// IdentityStore persists enrollment credentials securely.
type IdentityStore interface {
	Load(ctx context.Context) (Identity, error)
	Save(ctx context.Context, id Identity) error
	Clear(ctx context.Context) error
	SetServer(ctx context.Context, url string) error
}

// Identity is the enrolled device view.
type Identity struct {
	DeviceID    string
	DeviceToken string
	Server      string
	CACertPath  string
	LastHB      string
}

// NetworkEnforcer applies/observes proxy + PAC.
type NetworkEnforcer interface {
	Observe(ctx context.Context) (proxyMode, pacURL string, err error)
	Apply(ctx context.Context, net domain.NetworkPolicy) error
}

// TrustEnforcer installs/verifies the appliance CA.
type TrustEnforcer interface {
	Observe(ctx context.Context) (trusted bool, fingerprint string, err error)
	Apply(ctx context.Context, trust domain.TrustPolicy) error
}

// DNSEnforcer applies DNS / NRPT policy.
type DNSEnforcer interface {
	Observe(ctx context.Context) (mode string, err error)
	Apply(ctx context.Context, dns domain.DNSPolicy) error
}

// FirewallEnforcer applies Windows Firewall soft anti-bypass rules.
type FirewallEnforcer interface {
	Observe(ctx context.Context) (fingerprint string, err error)
	Apply(ctx context.Context, desired domain.DesiredState) error
}

// BrowserEnforcer applies Edge/Chrome/Firefox/Brave policy registry keys.
type BrowserEnforcer interface {
	Observe(ctx context.Context) (ok bool, err error)
	Apply(ctx context.Context, browser domain.BrowserPolicy) error
}

// SoftwareEnforcer inventories installed browsers and installs hashed MSI packages.
type SoftwareEnforcer interface {
	ObserveInstalled(ctx context.Context) ([]domain.InstalledBrowser, error)
	Install(ctx context.Context, pkg domain.SoftwareBrowser, deviceToken string) error
}

// DLPEngine runs sensors, spool, and flush.
type DLPEngine interface {
	SpoolDepth(ctx context.Context) (int, error)
	Flush(ctx context.Context, deviceToken string) (int, error)
	StartSensors(ctx context.Context, policy domain.DLPPolicy) error
	StopSensors(ctx context.Context) error
}

// ActionJournal append-only local audit of reconcile actions.
type ActionJournal interface {
	Append(ctx context.Context, result domain.ActionResult) error
}

// HealthSink publishes snapshots for tray UI.
type HealthSink interface {
	Publish(snapshot domain.TelemetrySummary)
}
