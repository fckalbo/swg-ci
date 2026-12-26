package health

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/network"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/rbiopen"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/osuser"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
)

// Reconciler runs Observe → Diff → Act → Re-Observe → Report on an interval.
type Reconciler struct {
	Clients  ports.PolicyGetter
	Identity ports.IdentityStore
	Network  ports.NetworkEnforcer
	Trust    ports.TrustEnforcer
	DNS      ports.DNSEnforcer
	Firewall ports.FirewallEnforcer
	Browser  ports.BrowserEnforcer
	Software ports.SoftwareEnforcer
	DLP      ports.DLPEngine
	Journal  ports.ActionJournal
	// Activity is the endpoint activity sensor (W7 AS-4). Nil: the heartbeat says off.
	Activity ports.ActivitySensor
	Health   ports.HealthSink

	Interval time.Duration

	// MigrateControlPlane probes, persists, and swaps. Returns undo for first-tick revert.
	MigrateControlPlane func(ctx context.Context, newURL string) (undo func() error, err error)

	// Pin loads the appliance pin; the ack reports appliance_pin "pinned" or "missing" (F-002).
	Pin func() (pin.Pin, error)

	// PromoteCA is called after a successful report over a client whose TLS verified a leaf of
	// the next CA (a CA rotation reached :8443), with that CA's SHA-256 (W2-PF15).
	PromoteCA func(ctx context.Context, nextCASHA256 string)

	// SyncClient realigns the live control-plane client's next-CA trust with the pin before the
	// client is used (W2-PF15). A migrate revert can restore a client built under a different
	// next-CA state; this is the invariant, not a one-off call site.
	SyncClient func(ctx context.Context) error

	mu              sync.Mutex
	runMu           sync.Mutex
	lastDesired     domain.DesiredState
	appliedVersion  int64
	lastDrift       string
	driftCount      int
	planeRejected   bool
	refused         []string
	lastRBILaunchID string
	stop            chan struct{}

	// unsignedAdmitted: lastDesired holds unsigned sections from the pinned HTTPS channel. Until
	// then nothing authenticated says what proxy, DNS, firewall or browser policy this PC should
	// have, and the agent leaves them as they are.
	unsignedAdmitted bool

	// activityAuth: this tick's answer came over the pinned HTTPS (or recorded-CA) channel. Only
	// then may the sensor act on the activity block, reset its expiry, or flush.
	activityAuth bool
}

func (r *Reconciler) policy() ports.PolicyClient {
	if r == nil || r.Clients == nil {
		return nil
	}
	return r.Clients.Get()
}

// Start begins the reconcile loop in a background goroutine.
func (r *Reconciler) Start(ctx context.Context) {
	if r.Interval <= 0 {
		r.Interval = 45 * time.Second
	}
	r.stop = make(chan struct{})
	go r.loop(ctx)
}

// Stop signals the loop to exit.
func (r *Reconciler) Stop() {
	if r.stop != nil {
		close(r.stop)
	}
}

func (r *Reconciler) loop(ctx context.Context) {
	ticker := time.NewTicker(r.Interval)
	defer ticker.Stop()
	_ = r.Once(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-r.stop:
			return
		case <-ticker.C:
			if err := r.Once(ctx); err != nil {
				log.Printf("swg-agent reconcile: %v", err)
			}
		}
	}
}

// Once runs a single reconcile cycle.
func (r *Reconciler) Once(ctx context.Context) error {
	r.runMu.Lock()
	defer r.runMu.Unlock()
	id, err := r.Identity.Load(ctx)
	if err != nil {
		return err
	}
	if id.DeviceToken == "" || id.Server == "" {
		return nil // not enrolled
	}
	if r.SyncClient != nil {
		if err := r.SyncClient(ctx); err != nil {
			log.Printf("swg-agent control-plane client sync: %v", err)
		}
	}

	pol := r.policy()
	if pol == nil {
		return nil
	}
	r.migrateDLPSpool(id.DeviceToken)
	id = r.maybeRefreshToken(ctx, id)
	pol = r.policy()
	if pol == nil {
		return nil
	}
	desired, err := pol.FetchDesiredState(ctx, id.DeviceToken)
	fetched := err == nil
	var refused []string
	if err != nil {
		// Offline: keep enforcing last-good desired if we have one.
		r.mu.Lock()
		desired = r.lastDesired
		r.activityAuth = false // no answer this tick: the sensor's expiry clock keeps running
		r.mu.Unlock()
		if desired.Version == 0 {
			return err
		}
	} else {
		desired, refused = r.admit(pol, desired)
		r.mu.Lock()
		r.lastDesired = desired
		r.planeRejected = false
		r.mu.Unlock()
	}

	r.mu.Lock()
	r.refused = refused
	holdUnsigned := !r.unsignedAdmitted
	r.mu.Unlock()
	if len(refused) > 0 && r.Journal != nil {
		_ = r.Journal.Append(ctx, domain.ActionResult{
			ActionID:  "RefuseUnsigned-v" + strconv.FormatInt(desired.Version, 10),
			Type:      domain.ActionRefuseUnsigned,
			Error:     "refused " + strings.Join(refused, ", "),
			Timestamp: time.Now().UTC().Format(time.RFC3339),
		})
	}

	var undoMigrate func() error
	if fetched {
		undoMigrate = r.maybeMigrate(ctx, id, desired)
		pol = r.policy()
		if pol == nil {
			return nil
		}
	}

	if strings.EqualFold(strings.TrimSpace(desired.Network.ProxyMode), "direct") {
		network.RemoveLeftoverPACFile()
	}

	// Pilot UX: open Kasm when SaaS RBI fired (Edge does not show CONNECT 403 HTML).
	if desired.RBILaunch != nil {
		url := strings.TrimSpace(desired.RBILaunch.URL)
		id := strings.TrimSpace(desired.RBILaunch.ID)
		r.mu.Lock()
		seen := id != "" && id == r.lastRBILaunchID
		r.mu.Unlock()
		if url != "" && !seen {
			if err := rbiopen.OpenHTTPS(url); err != nil {
				log.Printf("swg-agent rbi_launch open failed: %v", err)
			} else {
				log.Printf("swg-agent rbi_launch opened id=%s host=%s", id, desired.RBILaunch.DestHost)
				r.mu.Lock()
				if id != "" {
					r.lastRBILaunchID = id
				}
				r.mu.Unlock()
			}
		}
	}

	observed, err := r.observe(ctx)
	if err != nil {
		return err
	}
	r.mu.Lock()
	observed.AppliedVersion = r.appliedVersion
	r.mu.Unlock()

	diff := domain.ComputeDiff(desired, observed)
	proxyApplyFailed := false
	for _, act := range diff.Actions {
		if holdUnsigned && unsignedAction(act.Type) {
			// The sections are empty because none was authenticated, not because the appliance
			// asked for nothing: do not clear what the PC has.
			continue
		}
		res := r.act(ctx, id.DeviceToken, desired, act)
		if act.Type == domain.ActionApplyProxy && !res.OK {
			proxyApplyFailed = true
		}
		if r.Journal != nil {
			_ = r.Journal.Append(ctx, res)
		}
	}

	// Re-observe after Act so heartbeat/ack/tray flags match the PC, not pre-act state.
	if post, err := r.observe(ctx); err == nil {
		observed = post
	}
	r.mu.Lock()
	observed.AppliedVersion = r.appliedVersion
	r.mu.Unlock()
	postDiff := domain.ComputeDiff(desired, observed)

	r.mu.Lock()
	if r.planeRejected {
		r.lastDrift = "control_plane_url_rejected"
		postDiff.Drift = append(postDiff.Drift, "control_plane_url_rejected")
	} else if proxyApplyFailed {
		r.lastDrift = "proxy_apply_failed"
		postDiff.Drift = append(postDiff.Drift, "proxy_apply_failed")
	} else if len(postDiff.Drift) > 0 {
		r.lastDrift = postDiff.Drift[0]
	} else {
		r.lastDrift = ""
	}
	r.driftCount += len(diff.Drift)
	r.mu.Unlock()

	summary := r.summary(desired, observed, postDiff)
	r.mu.Lock()
	activityAuth := r.activityAuth
	r.mu.Unlock()
	if r.Activity != nil {
		rep := r.Activity.Apply(ctx, desired.Activity, activityAuth)
		if rep.State != "" {
			summary.ActivityState = rep.State
		}
		summary.SessionUsers = rep.SessionUsers
		summary.ActivitySensor = rep.Sensor
	}
	if r.Health != nil {
		r.Health.Publish(summary)
	}
	ackErr := pol.AckDesiredState(ctx, id.DeviceToken, summary)
	hbErr := pol.Heartbeat(ctx, id.DeviceToken, summary)
	if undoMigrate != nil && (ackErr != nil || hbErr != nil) {
		log.Printf("swg-agent control-plane first-tick report failed; reverting")
		if err := undoMigrate(); err != nil {
			log.Printf("swg-agent control-plane revert: %v", err)
		}
		r.markPlaneRejected()
		summary.ControlPlaneURLRejected = true
		summary.LastDrift = "control_plane_url_rejected"
	}
	if hbErr == nil && ackErr == nil {
		if v, ok := pol.(nextCAVerifier); ok && r.PromoteCA != nil {
			if sum := v.VerifiedNextCA(); sum != "" {
				r.PromoteCA(ctx, sum)
			}
		}
		hb := time.Now().UTC().Format(time.RFC3339)
		_ = state.WriteRuntimeStatus(state.RuntimeStatus{
			LastHeartbeat: hb,
			BrowserOK:     summary.BrowserOK,
			ProxyOK:       summary.ProxyOK,
			CAOK:          summary.CAOK,
			DNSOK:         summary.DNSOK,
			LastDrift:     summary.LastDrift,
			Overall:       Overall(summary, true, hb, time.Now(), StaleAfter(r.Interval)),
			ProxyMode:     desired.Network.ProxyMode,
			GatewayHost:   desired.Network.GatewayHost,
			HTTPPort:      desired.Network.HTTPPort,
		})
	}

	r.mu.Lock()
	r.appliedVersion = desired.Version
	r.mu.Unlock()

	// Activity rows go after a good report only, never on the tick that swapped the control-plane
	// address (its first-tick revert must see nothing else), only on an authenticated answer, and
	// only through a client that posts over HTTPS. A failed flush keeps the rows and changes
	// nothing else.
	if r.Activity != nil && activityAuth && ackErr == nil && hbErr == nil && undoMigrate == nil {
		if post, ok := pol.(ports.ActivityPoster); ok {
			if err := r.Activity.Flush(ctx, post, id.DeviceToken); err != nil {
				log.Printf("swg-agent activity flush: %v", err)
			}
		}
	}

	// DLP's sensors follow the visibility on every tick: on starts them, off stops them on the
	// tick it arrives (F-1; StopSensors is safe when they are already stopped). After the report,
	// so the ack, the heartbeat and the first-tick revert are as they were.
	if r.DLP != nil {
		if desired.DLP.Visibility {
			_ = r.DLP.StartSensors(ctx, desired.DLP)
		} else {
			_ = r.DLP.StopSensors(ctx)
		}
	}
	return nil
}

// Admitted reports whether an authenticated answer has been taken in this run of the service
// (F-002). Until then LastDesired carries no authenticated proxy intent.
func (r *Reconciler) Admitted() bool {
	if r == nil {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.unsignedAdmitted
}

// LastDesired is the last fetched DesiredState (empty if never enrolled).
func (r *Reconciler) LastDesired() domain.DesiredState {
	if r == nil {
		return domain.DesiredState{}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastDesired
}

type tokenRefresher interface {
	RefreshDeviceToken(ctx context.Context, deviceToken string) (string, error)
}

// pinnedChannel and caFileChannel are the control-plane client's word on how its answers arrive
// (controlplane.Client): over HTTPS verified against the CA the agent pinned, or against the
// recorded CA file of an agent that was never pinned.
type pinnedChannel interface {
	PinnedChannel() bool
}

type caFileChannel interface {
	CAFileChannel() bool
}

// nextCAVerifier is the control-plane client's word that one of its TLS handshakes verified a leaf
// chaining to the pin's next CA (controlplane.Client.VerifiedNextCA).
type nextCAVerifier interface {
	VerifiedNextCA() string
}

// admit decides what an answer may order (F-002). The control address, the CA and the packages
// carry a box-key signature and are checked where they are used, whatever the channel. Nothing
// signs the rest (proxy, DNS, firewall, browser policy, DLP policy, the one-shot RBI launch), so it
// is taken only from an authenticated channel:
//   - a pinned agent: the pinned HTTPS control channel only;
//   - an agent that was never pinned (enrolled before r1.1.0, no box key in its install folder):
//     HTTPS verified against its recorded CA file, the trust it had before (CTO ruling, round 2);
//   - an agent whose pin is lost (gone, unreadable, replaced): nothing. It never falls back to the
//     rule of an agent that was never pinned.
//
// From any other answer those sections are refused and named in the ack, and the last
// authenticated ones stay in force (none yet: the PC is left as it is). So a plain HTTP answer can
// move the agent to the signed https:// address and do nothing else.
func (r *Reconciler) admit(pol ports.PolicyClient, got domain.DesiredState) (domain.DesiredState, []string) {
	var pinErr error
	if r.Pin != nil {
		_, pinErr = r.Pin()
	}
	pinned := false
	if c, ok := pol.(pinnedChannel); ok && c.PinnedChannel() {
		pinned = pinErr == nil
	}
	caFile := false
	if c, ok := pol.(caFileChannel); ok && c.CAFileChannel() {
		caFile = r.Pin != nil && errors.Is(pinErr, identity.ErrNoPin)
	}
	if pinned || caFile {
		r.mu.Lock()
		r.unsignedAdmitted = true
		r.activityAuth = true
		r.mu.Unlock()
		return got, nil
	}
	why, reason := "unauthenticated", "not received over the pinned HTTPS control channel"
	switch {
	case r.Pin == nil:
		why, reason = "no_pin", "no appliance pin"
	case pinErr == nil:
	case errors.Is(pinErr, identity.ErrNoPin):
		why, reason = "no_pin", "no appliance pin, and not received over HTTPS verified against the recorded CA file"
	default:
		why, reason = "pin_lost", pinErr.Error()
	}
	r.mu.Lock()
	admitted := r.lastDesired
	r.activityAuth = false
	r.mu.Unlock()
	// Only what is signed, plus the version the ack reports, comes from this answer.
	admitted.Version, admitted.ETag = got.Version, got.ETag
	admitted.ControlPlaneURL, admitted.ControlPlaneURLSignature = got.ControlPlaneURL, got.ControlPlaneURLSignature
	admitted.Trust = got.Trust
	admitted.Software = got.Software
	admitted.RBILaunch = nil
	// admitted.Activity stays the last authenticated block: an unauthenticated answer turns the
	// sensor neither on nor off (CTO ruling AS-4 6.3); the sensor's own expiry handles staleness.

	var refused []string
	for _, section := range unsignedSections(got) {
		refusal := &pin.Refusal{Code: section + ":" + why, Reason: reason}
		log.Printf("swg-agent %v", refusal)
		refused = append(refused, refusal.Code)
	}
	if activityRefused(got.Activity, admitted.Activity) {
		refusal := &pin.Refusal{Code: "activity:" + why, Reason: reason}
		log.Printf("swg-agent %v", refusal)
		refused = append(refused, refusal.Code)
	}
	return admitted, refused
}

// activityRefused: an unauthenticated activity block is reported as refused when it would have
// changed something that matters: it asks for on, or it differs from a kept block that is on (a
// forged off). An absent or off block with nothing on kept is not worth a refusal.
func activityRefused(got, kept json.RawMessage) bool {
	if !activityAsksOn(got) && !activityAsksOn(kept) {
		return false
	}
	return !bytes.Equal(bytes.TrimSpace(got), bytes.TrimSpace(kept))
}

// activityAsksOn: the activity block asks the sensor to run.
func activityAsksOn(raw json.RawMessage) bool {
	var b struct {
		On bool `json:"on"`
	}
	return len(raw) > 0 && json.Unmarshal(raw, &b) == nil && b.On
}

// unsignedSections names the unsigned sections an answer carries, as the ack reports them.
func unsignedSections(ds domain.DesiredState) []string {
	var out []string
	for _, s := range []struct {
		name    string
		section any
	}{
		{"network", ds.Network},
		{"dns", ds.DNS},
		{"firewall", ds.Firewall},
		{"browser", ds.Browser},
		{"dlp", ds.DLP},
	} {
		if !reflect.ValueOf(s.section).IsZero() {
			out = append(out, s.name)
		}
	}
	if ds.RBILaunch != nil {
		out = append(out, "rbi_launch")
	}
	return out
}

// refusalsIn returns every *pin.Refusal in err, also inside errors.Join.
func refusalsIn(err error) []*pin.Refusal {
	if err == nil {
		return nil
	}
	if r, ok := err.(*pin.Refusal); ok {
		return []*pin.Refusal{r}
	}
	switch u := err.(type) {
	case interface{ Unwrap() []error }:
		var out []*pin.Refusal
		for _, e := range u.Unwrap() {
			out = append(out, refusalsIn(e)...)
		}
		return out
	case interface{ Unwrap() error }:
		return refusalsIn(u.Unwrap())
	}
	return nil
}

// unsignedAction is true for the actions that enforce an unsigned section.
func unsignedAction(t domain.ActionType) bool {
	switch t {
	case domain.ActionApplyProxy, domain.ActionApplyDNS, domain.ActionApplyFirewall, domain.ActionApplyBrowser, domain.ActionFlushDLP:
		return true
	}
	return false
}

func (r *Reconciler) maybeMigrate(ctx context.Context, id ports.Identity, desired domain.DesiredState) func() error {
	r.mu.Lock()
	r.planeRejected = false
	r.mu.Unlock()
	want := strings.TrimSpace(desired.ControlPlaneURL)
	if want == "" || r.MigrateControlPlane == nil {
		return nil
	}
	if controlplane.EqualBaseURL(want, id.Server) {
		return nil
	}
	// https only: a forged :8010 answer cannot move the agent to a plain-HTTP control plane (F-002).
	if _, err := controlplane.ValidateRetargetURL(want); err != nil {
		log.Printf("swg-agent control-plane url rejected: %v", err)
		r.markPlaneRejected()
		return nil
	}
	// Box-key signature: refuse unsigned or wrong-key retargets (same pin as CA/packages).
	if r.Pin == nil {
		log.Printf("swg-agent control-plane url rejected: no appliance pin loader")
		r.mu.Lock()
		r.refused = append(r.refused, "control_plane:no_pin")
		r.mu.Unlock()
		r.markPlaneRejected()
		return nil
	}
	p, err := r.Pin()
	if err != nil {
		log.Printf("swg-agent control-plane url rejected: no appliance pin: %v", err)
		r.mu.Lock()
		r.refused = append(r.refused, "control_plane:no_pin")
		r.mu.Unlock()
		r.markPlaneRejected()
		return nil
	}
	fresh := pin.Freshness{Counter: desired.ControlPlaneCounter, IssuedAt: desired.ControlPlaneIssuedAt}
	if err := p.AcceptControlPlaneURL(want, desired.ControlPlaneURLSignature, desired.ControlPlaneURLSignatureV2, fresh, pin.Counters()); err != nil {
		log.Printf("swg-agent control-plane url rejected: %v", err)
		var refusal *pin.Refusal
		if errors.As(err, &refusal) {
			r.mu.Lock()
			r.refused = append(r.refused, refusal.Code)
			r.mu.Unlock()
		}
		r.markPlaneRejected()
		return nil
	}
	undo, err := r.MigrateControlPlane(ctx, want)
	if err != nil {
		log.Printf("swg-agent control-plane retarget rejected: %v", err)
		r.markPlaneRejected()
		return nil
	}
	return undo
}

func (r *Reconciler) markPlaneRejected() {
	r.mu.Lock()
	r.planeRejected = true
	r.lastDrift = "control_plane_url_rejected"
	r.mu.Unlock()
}

// dlpSpoolMigrator and dlpQuarantine are optional DLP engine capabilities (AG-01).
type dlpSpoolMigrator interface {
	MigrateSpool(deviceToken string) error
}

type dlpQuarantine interface {
	QuarantinedCount(ctx context.Context) (int, error)
}

type dlpQuarantineDropped interface {
	QuarantineDroppedCount(ctx context.Context) (int, error)
}

// migrateDLPSpool moves a spool written under the token-derived key of earlier agents to the
// device spool key while the current token is still the one it was written under: it runs before
// maybeRefreshToken replaces the token (AG-01).
func (r *Reconciler) migrateDLPSpool(token string) {
	m, ok := r.DLP.(dlpSpoolMigrator)
	if !ok || token == "" {
		return
	}
	if err := m.MigrateSpool(token); err != nil {
		log.Printf("swg-agent dlp spool migrate: %v", err)
	}
}

func (r *Reconciler) maybeRefreshToken(ctx context.Context, id ports.Identity) ports.Identity {
	pol := r.policy()
	rf, ok := pol.(tokenRefresher)
	if !ok {
		return id
	}
	if !identity.ShouldRefreshToken(id.DeviceToken, time.Now().UTC(), 0) {
		return id
	}
	newTok, err := rf.RefreshDeviceToken(ctx, id.DeviceToken)
	if err != nil {
		log.Printf("swg-agent token refresh: %v", err)
		return id
	}
	id.DeviceToken = newTok
	if err := r.Identity.Save(ctx, id); err != nil {
		log.Printf("swg-agent token save: %v", err)
	}
	return id
}

func (r *Reconciler) observe(ctx context.Context) (domain.ObservedState, error) {
	var obs domain.ObservedState
	if r.Network != nil {
		mode, pac, err := r.Network.Observe(ctx)
		if err == nil {
			obs.ProxyMode = mode
			obs.PACURL = pac
		}
	}
	if r.Trust != nil {
		ok, fp, err := r.Trust.Observe(ctx)
		if err == nil {
			obs.CATrusted = ok
			obs.CAFingerprint = fp
		}
		if io, ok := r.Trust.(interface{ ObserveInterception() string }); ok {
			obs.InterceptionCAFingerprint = io.ObserveInterception()
		}
	}
	if r.Pin != nil {
		if p, err := r.Pin(); err == nil {
			obs.NextCASHA256 = p.NextCASHA256()
		}
	}
	if r.DNS != nil {
		mode, err := r.DNS.Observe(ctx)
		if err == nil {
			obs.DNSMode = mode
		}
	}
	if r.Firewall != nil {
		fp, err := r.Firewall.Observe(ctx)
		if err == nil {
			obs.FirewallFingerprint = fp
		}
	}
	if r.Browser != nil {
		ok, err := r.Browser.Observe(ctx)
		if err == nil {
			obs.BrowserOK = ok
		}
	}
	if r.Software != nil {
		installed, err := r.Software.ObserveInstalled(ctx)
		if err == nil {
			obs.InstalledBrowsers = installed
		}
	}
	if r.DLP != nil {
		depth, err := r.DLP.SpoolDepth(ctx)
		if err == nil {
			obs.DLPSpoolDepth = depth
		}
		if q, ok := r.DLP.(dlpQuarantine); ok {
			if n, err := q.QuarantinedCount(ctx); err == nil {
				obs.DLPSpoolQuarantined = n
			}
		}
		if q, ok := r.DLP.(dlpQuarantineDropped); ok {
			if n, err := q.QuarantineDroppedCount(ctx); err == nil {
				obs.DLPSpoolQuarantineDropped = n
			}
		}
	}
	return obs, nil
}

func (r *Reconciler) act(ctx context.Context, token string, desired domain.DesiredState, act domain.Action) domain.ActionResult {
	res := domain.ActionResult{
		ActionID:  act.ID,
		Type:      act.Type,
		Timestamp: time.Now().UTC().Format(time.RFC3339),
	}
	var err error
	switch act.Type {
	case domain.ActionApplyProxy:
		if r.Network != nil {
			err = r.Network.Apply(ctx, desired.Network)
		}
	case domain.ActionInstallCA:
		if r.Trust != nil {
			err = r.Trust.Apply(ctx, desired.Trust)
		}
	case domain.ActionApplyDNS:
		if r.DNS != nil {
			err = r.DNS.Apply(ctx, desired.DNS)
		}
	case domain.ActionApplyFirewall:
		if r.Firewall != nil {
			err = r.Firewall.Apply(ctx, desired)
		}
	case domain.ActionApplyBrowser:
		if r.Browser != nil {
			err = r.Browser.Apply(ctx, desired.Browser)
		}
	case domain.ActionInstallSoftware:
		if r.Software != nil {
			pkg := softwareFromAction(desired, act)
			err = r.Software.Install(ctx, pkg, token)
		}
	case domain.ActionFlushDLP:
		if r.DLP != nil {
			_, err = r.DLP.Flush(ctx, token)
		}
	case domain.ActionReportHealth, domain.ActionNoop:
		// no-op
	}
	if err != nil {
		res.OK = false
		res.Error = err.Error()
		// A CA or package the pinned appliance key did not sign: reported in the ack (F-002). One
		// action can refuse more than one thing (the live and the staged CA): all are reported.
		for _, refusal := range refusalsIn(err) {
			log.Printf("swg-agent %v", refusal)
			r.mu.Lock()
			r.refused = append(r.refused, refusal.Code)
			r.mu.Unlock()
		}
	} else {
		res.OK = true
	}
	return res
}

func (r *Reconciler) summary(desired domain.DesiredState, observed domain.ObservedState, diff domain.Diff) domain.TelemetrySummary {
	r.mu.Lock()
	defer r.mu.Unlock()
	hostname, _ := os.Hostname()
	pinState, pinnedCA, nextCA := "", "", ""
	if r.Pin != nil {
		pinState = "pinned"
		if p, err := r.Pin(); err != nil {
			pinState = "missing"
		} else {
			pinnedCA, nextCA = p.CASHA256, p.NextCASHA256()
		}
	}
	// An empty network order (nothing authenticated yet, or the section refused) or "none" (the
	// appliance has no client gateway address) leaves the PC without a proxy: off the path, not
	// "proxy OK" (AG-07, round 2). The frozen baseline is proxy_mode=direct.
	mode := strings.ToLower(strings.TrimSpace(desired.Network.ProxyMode))
	proxyOK := mode != "" && mode != "none" && len(filterPrefix(diff.Drift, "proxy")) == 0
	return domain.TelemetrySummary{
		AppliedVersion:            desired.Version,
		ProxyOK:                   proxyOK,
		CAOK:                      observed.CATrusted,
		CAFingerprint:             observed.CAFingerprint,
		DNSOK:                     len(filterPrefix(diff.Drift, "dns")) == 0,
		BrowserOK:                 observed.BrowserOK || !hasBrowserKeys(desired.Browser),
		DLPSpoolDepth:             observed.DLPSpoolDepth,
		DLPSpoolQuarantined:       observed.DLPSpoolQuarantined,
		DLPSpoolQuarantineDropped: observed.DLPSpoolQuarantineDropped,
		LastDrift:                 r.lastDrift,
		DriftCount:                r.driftCount,
		InstalledBrowsers:         observed.InstalledBrowsers,
		Hostname:                  strings.TrimSpace(hostname),
		OSUser:                    osuser.Interactive(),
		ControlPlaneURLRejected:   r.planeRejected,
		AppliancePin:              pinState,
		PinnedCASHA256:            pinnedCA,
		NextCASHA256:              nextCA,
		Refused:                   append([]string(nil), r.refused...),
		ActivityState:             domain.ActivityOff,
	}
}

func hasBrowserKeys(browser domain.BrowserPolicy) bool {
	return len(browser.Edge) > 0 || len(browser.Chrome) > 0 || len(browser.Firefox) > 0 || len(browser.Brave) > 0
}

func softwareFromAction(desired domain.DesiredState, act domain.Action) domain.SoftwareBrowser {
	id := ""
	if act.Meta != nil {
		id = act.Meta["id"]
	}
	for _, pkg := range desired.Software.Browsers {
		if pkg.ID == id {
			return pkg
		}
	}
	meta := act.Meta
	if meta == nil {
		meta = map[string]string{}
	}
	return domain.SoftwareBrowser{
		ID:      id,
		Version: meta["version"],
		SHA256:  meta["sha256"],
		URL:     meta["url"],
	}
}

func filterPrefix(items []string, prefix string) []string {
	var out []string
	for _, s := range items {
		if len(s) >= len(prefix) && s[:len(prefix)] == prefix {
			out = append(out, s)
		}
	}
	return out
}
