package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/activity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/config"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/channels"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/decision"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/browser"
	enginedlp "github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/dns"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/firewall"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/health"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/network"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/software"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/telemetry"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/trust"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/pin"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ports"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/state"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/transport"
)

// App is the composition root for the SWG Agent service.
type App struct {
	Cfg        config.Config
	Store      *identity.Store
	Clients    *ClientProvider
	Reconciler *health.Reconciler
	Health     *telemetry.HealthBus
	DLP        *enginedlp.Engine
	IPC        *ipc.Server

	trust *trust.Enforcer // CA files and the trust store (CA rotation, W2-PF15)

	sensor *activity.Sensor // the endpoint activity sensor (W7 AS-4); the tray's notice acks reach it (AS-7)

	justifyMu sync.Mutex
	justifyCh map[string]chan decision.JustifyResponse

	jobMu sync.Mutex
	job   ipc.SoftwareJob
}

// New wires adapters for an enrolled device (server from identity store).
func New(cfg config.Config) (*App, error) {
	store := identity.NewStore()
	// "Pinned" includes a pin that is lost: such an agent never gets the never-pinned rules
	// (skip-verify, the system roots, unsigned sections over its CA file) back (F-002).
	transport.AppliancePinned = func() bool {
		_, err := store.LoadPin(context.Background())
		return !errors.Is(err, identity.ErrNoPin)
	}
	// Control-plane TLS is anchored in the pinned CA, not in whatever the CA file holds (F-002).
	transport.PinnedCA = func() (string, bool) {
		p, err := store.LoadPin(context.Background())
		if err != nil {
			return "", !errors.Is(err, identity.ErrNoPin)
		}
		return p.CASHA256, true
	}
	// During a CA rotation :8443 also trusts the pin's next CA (W2-PF15). A lost pin has none.
	transport.NextCA = func() []byte {
		p, err := store.LoadPin(context.Background())
		if err != nil || p.NextCAPEM == "" {
			return nil
		}
		return []byte(p.NextCAPEM)
	}
	id, err := store.Load(context.Background())
	if err != nil {
		return nil, err
	}
	caPath := cfg.CACertPath
	if caPath == "" {
		caPath = id.CACertPath
	}
	// Before the client is built: an agent that takes its pin now gets the pinned channel now.
	ensurePin(context.Background(), store, installDir())
	var policy *controlplane.Client
	if id.Server != "" {
		policy, err = controlplane.New(id.Server, caPath)
		if err != nil {
			return nil, err
		}
	}
	loadPin := func() (pin.Pin, error) { return store.LoadPin(context.Background()) }
	clients := NewClientProvider(policy)
	bus := telemetry.NewHealthBus()
	journal := telemetry.NewJournal()
	dlpEng := enginedlp.NewEngine(store, clients)

	a := &App{
		Cfg:       cfg,
		Store:     store,
		Clients:   clients,
		Health:    bus,
		DLP:       dlpEng,
		justifyCh: map[string]chan decision.JustifyResponse{},
	}

	dlpEng.SetPrompt(a.promptJustify)

	soft := software.NewEnforcer(func(ctx context.Context, token, rawURL, dest string) error {
		live := a.Clients.Live()
		if live == nil {
			return fmt.Errorf("not enrolled")
		}
		return live.DownloadPackage(ctx, token, rawURL, dest)
	})
	soft.OnProgress = a.onSoftwareProgress
	soft.Pin = loadPin
	trustEnf := trust.NewEnforcer(caPath)
	trustEnf.Pin = loadPin
	trustEnf.Stage = a.stageNextCA
	trustEnf.Unstage = a.unstageNextCA
	a.trust = trustEnf

	// The pipe server first: its tray connections are the sensor's tray-alive signal (W7 AS-7).
	a.IPC = ipc.NewServer(ipc.DefaultPipeName, a.handleIPC)
	// The endpoint activity sensor (W7 AS-4): program starts (AS-5, Windows only) and DLP's file
	// source (AS-6), the PC's signed-in sessions (the list DLP's hub reads) and each session's tray
	// over the pipe (AS-7).
	a.sensor = newSensor(sensorParts{
		Dir:           state.Dir(),
		Key:           dlp.DeviceSpoolKey,
		DLP:           dlpEng,
		Trays:         a.IPC.Trays(),
		ProgramStarts: activity.NewProgramStartSource,
	})

	rec := &health.Reconciler{
		Clients:  clients,
		Identity: store,
		Network:  network.NewEnforcer(),
		Trust:    trustEnf,
		DNS:      dns.NewEnforcer(),
		Firewall: firewall.NewEnforcer(),
		Browser:  browser.NewEnforcer(),
		Software: soft,
		DLP:      dlpEng,
		Journal:  journal,
		// The endpoint activity sensor (W7 AS-4), with the session list and tray signal (AS-7).
		Activity:            a.sensor,
		Health:              bus,
		Interval:            cfg.ReconcileEvery,
		MigrateControlPlane: a.MigrateControlPlane,
		Pin:                 loadPin,
		PromoteCA:           a.promoteNextCA,
		SyncClient:          a.ensureLiveClientMatchesPin,
	}
	a.Reconciler = rec
	if policy != nil {
		policy.OnDownloadProgress = a.onDownloadProgress
	}
	return a, nil
}

// sensorParts is what the endpoint activity sensor is wired to on this PC (W7 integration).
type sensorParts struct {
	Dir   string                 // the service's state folder
	Key   func() ([]byte, error) // the device spool key
	Now   func() time.Time       // nil: the clock
	DLP   *enginedlp.Engine      // its file source (AS-6) and its session list (AS-6 + AS-7)
	Trays activity.Trays         // the pipe server's tray connections (AS-7)
	// ProgramStarts builds the ETW program-start source (activity.NewProgramStartSource, AS-5).
	ProgramStarts func(activity.ProgramStartOptions) (activity.Source, error)
}

// newSensor wires the sensor. Its sources are the program-start source (Windows only; elsewhere
// there is none, design §3.2) and DLP's file source on the same hub, so a write is never watched
// twice. It reads the one session list DLP's hub reads: active and disconnected sessions count as
// signed in, session 0 and service accounts never do. Every source asks the one Sensor.Wants
// before it reads a file, so nothing is hashed for a kind or a person the sensor would drop.
func newSensor(p sensorParts) *activity.Sensor {
	var sensor *activity.Sensor // set below, before any source is started (the sensor starts them)
	var sources []activity.Source
	if p.ProgramStarts != nil {
		src, err := p.ProgramStarts(activity.ProgramStartOptions{
			Lost:    func(n int64) { sensor.NoteLost(n) },
			Wants:   func(id int, sid string) bool { return sensor.Wants(activity.KindProgramStart, id, sid) },
			Session: func(id int) bool { return sensor.WantsSession(activity.KindProgramStart, id) },
		})
		switch {
		case err == nil:
			sources = append(sources, src)
		case errors.Is(err, activity.ErrProgramStartsUnsupported): // not Windows: no program starts
		default:
			log.Printf("swg-agent activity: program-start source: %v", err)
		}
	}
	files := p.DLP.ActivityFileSource()
	sources = append(sources, files)
	sensor = activity.New(activity.Config{
		Dir:      p.Dir,
		Key:      p.Key,
		Now:      p.Now,
		Sources:  sources,
		Sessions: channels.SensorSessions{Lister: p.DLP.Sessions()},
		Trays:    p.Trays,
	})
	files.SetWants(sensor.Wants)
	return sensor
}

func (a *App) promptJustify(ctx context.Context, req decision.JustifyRequest) (decision.JustifyResponse, error) {
	ch := make(chan decision.JustifyResponse, 1)
	a.justifyMu.Lock()
	a.justifyCh[req.CorrelationID] = ch
	a.justifyMu.Unlock()
	defer func() {
		a.justifyMu.Lock()
		delete(a.justifyCh, req.CorrelationID)
		a.justifyMu.Unlock()
	}()

	body, _ := json.Marshal(ipc.JustifyReq{
		CorrelationID: req.CorrelationID,
		Path:          req.Path,
		DestClass:     req.DestClass,
		PolicyAction:  req.PolicyAction,
		Message:       req.Message,
	})
	if a.IPC != nil {
		a.IPC.Broadcast(ipc.Message{Type: ipc.TypeDLPJustifyReq, Body: body})
	}

	select {
	case <-ctx.Done():
		return decision.JustifyResponse{}, ctx.Err()
	case <-time.After(2 * time.Minute):
		return decision.JustifyResponse{Approved: false, Method: ipc.JustifyMethodAutoUnattended}, nil
	case resp := <-ch:
		return resp, nil
	}
}

func (a *App) handleIPC(msg ipc.Message) (*ipc.Message, error) {
	switch msg.Type {
	case ipc.TypePing:
		return &ipc.Message{Type: ipc.TypePong, ID: msg.ID}, nil
	case ipc.TypeHealthGet:
		h := a.healthBody()
		h.Activity = a.activityHealth(msg.Client)
		h.DLPChannels = a.dlpChannels()
		body, _ := json.Marshal(h)
		return &ipc.Message{Type: ipc.TypeHealth, ID: msg.ID, Body: body}, nil
	case ipc.TypeActivityNoticeAck:
		return a.ackActivityNotice(msg)
	case ipc.TypeSoftwareGet:
		snap, err := a.SoftwareSnapshot(context.Background())
		if err != nil {
			return nil, err
		}
		return &ipc.Message{Type: ipc.TypeSoftware, ID: msg.ID, Body: softwareRowsJSON(snap)}, nil
	case ipc.TypeSoftwareInstall:
		var req ipc.SoftwareInstallBody
		if err := json.Unmarshal(msg.Body, &req); err != nil {
			return nil, err
		}
		if err := a.StartSoftwareInstall(req.ID); err != nil {
			return nil, err
		}
		return &ipc.Message{Type: ipc.TypeStatus, ID: msg.ID, Body: []byte(`{"ok":true}`)}, nil
	case ipc.TypeSoftwareJobGet:
		body, _ := json.Marshal(a.SoftwareJob())
		return &ipc.Message{Type: ipc.TypeSoftwareProgress, ID: msg.ID, Body: body}, nil
	case ipc.TypeDLPEvent:
		var ev dlp.Event
		if err := json.Unmarshal(msg.Body, &ev); err != nil {
			return nil, err
		}
		a.DLP.IngestSessionEvent(ev)
		return &ipc.Message{Type: ipc.TypeStatus, ID: msg.ID, Body: []byte(`{"ok":true}`)}, nil
	case ipc.TypeDLPInlineReq:
		// W8: test-sign IPC harness — log-only allow. Never deny until WHQL claim gate.
		var req ipc.InlineReq
		if err := json.Unmarshal(msg.Body, &req); err != nil {
			return nil, err
		}
		log.Printf(
			"dlp.inline.req log-only allow corr=%s dest=%s path=%s pid=%d (kernel USB claim gated)",
			req.CorrelationID, req.DestClass, req.Path, req.PID,
		)
		body, _ := json.Marshal(ipc.InlineResp{
			CorrelationID: req.CorrelationID,
			Verdict:       "allow",
			PolicyAction:  "log",
			Note:          "kernel_usb_claim_gated",
		})
		return &ipc.Message{Type: ipc.TypeDLPInlineResp, ID: msg.ID, Body: body}, nil
	case ipc.TypeDLPJustifyResp:
		var resp ipc.JustifyResp
		if err := json.Unmarshal(msg.Body, &resp); err != nil {
			return nil, err
		}
		a.justifyMu.Lock()
		ch := a.justifyCh[resp.CorrelationID]
		a.justifyMu.Unlock()
		if ch != nil {
			ch <- decision.JustifyResponse{
				Justification: resp.Justification,
				Approved:      resp.Approved,
				Method:        resp.Method,
			}
		}
		return &ipc.Message{Type: ipc.TypeStatus, ID: msg.ID, Body: []byte(`{"ok":true}`)}, nil
	default:
		return &ipc.Message{Type: ipc.TypeError, ID: msg.ID, Body: []byte(`{"error":"unknown type"}`)}, nil
	}
}

// activityHealth is the activity record as the pipe client's own session sees it (W7 AS-7). The
// session is the one the pipe server measured from the client's process, never one the client
// named. A client whose session is unknown gets no block.
func (a *App) activityHealth(client *ipc.ClientSession) *ipc.ActivityHealth {
	if a.sensor == nil || client == nil {
		return nil
	}
	v := a.sensor.TrayView(client.ID)
	out := &ipc.ActivityHealth{PCState: v.State, Collecting: v.Collecting, NoticePending: v.NoticePending}
	if v.Notice != nil {
		out.Notice = &ipc.ActivityNotice{Version: v.Notice.Version, Contact: v.Notice.Contact, Lang: v.Notice.Lang, RetentionDays: v.RetentionDays}
	}
	return out
}

// ackActivityNotice takes the tray's "the notice was shown" for the pipe client's own session
// (AG-T12): the body carries the version only, and any session it names is never read. A wrong
// version, or an ack with no notice pending (off, expired, unlisted, already acked), is refused.
// Only the installed tray binary acknowledges (CTO ruling W7 AS-5/AS-7 questions, point 1): any
// other client the server measured is a CLI client and is refused.
func (a *App) ackActivityNotice(msg ipc.Message) (*ipc.Message, error) {
	if a.sensor == nil || msg.Client == nil || msg.Client.ID <= 0 {
		return nil, errors.New("activity notice ack: the pipe client's session is unknown")
	}
	if !msg.Client.Tray {
		return nil, errors.New("activity notice ack refused: the pipe client is not the installed tray")
	}
	var req ipc.ActivityNoticeAck
	if err := json.Unmarshal(msg.Body, &req); err != nil || req.Version <= 0 {
		return nil, errors.New("activity notice ack: no notice version")
	}
	n, pending := a.sensor.PendingNotice(msg.Client.ID)
	if !pending || n.Version != req.Version || !a.sensor.AckNotice(msg.Client.ID, req.Version) {
		return nil, errors.New("activity notice ack refused: no such notice pending for this session")
	}
	return &ipc.Message{Type: ipc.TypeStatus, ID: msg.ID, Body: []byte(`{"ok":true}`)}, nil
}

// dlpChannels: the session channels the tray may watch (W10 A30), from the desired state's DLP
// policy, and all off until an authenticated answer was taken in this run of the service.
func (a *App) dlpChannels() *ipc.DLPChannels {
	if a.Reconciler == nil {
		return dlpChannelsFor(domain.DLPPolicy{}, false)
	}
	return dlpChannelsFor(a.Reconciler.LastDesired().DLP, a.Reconciler.Admitted())
}

func dlpChannelsFor(p domain.DLPPolicy, admitted bool) *ipc.DLPChannels {
	if !admitted {
		return &ipc.DLPChannels{}
	}
	return &ipc.DLPChannels{
		Clipboard: channels.ChannelEnabled(p, domain.DestClipboard),
		Print:     channels.ChannelEnabled(p, domain.DestPrint),
	}
}

func (a *App) healthBody() ipc.HealthBody {
	id, idErr := a.Store.Load(context.Background())
	depth, _ := a.DLP.SpoolDepth(context.Background())
	snap, checked := a.Health.LatestChecked()
	rs, _ := state.LoadRuntimeStatus()
	overall := health.Overall(snap, checked, rs.LastHeartbeat, time.Now(), health.StaleAfter(a.Cfg.ReconcileEvery))
	switch {
	case idErr != nil:
		overall = "error"
	case id.DeviceToken == "" || id.Server == "":
		overall = "not_enrolled" // the service waits for the enrolment (W6F-INSTALL-R3)
	}
	body := ipc.HealthBody{
		DeviceID:        id.DeviceID,
		Server:          id.Server,
		ProxyOK:         snap.ProxyOK,
		CAOK:            snap.CAOK,
		DNSOK:           snap.DNSOK,
		BrowserOK:       snap.BrowserOK,
		DLPSpoolDepth:   depth,
		LastDrift:       snap.LastDrift,
		Overall:         overall,
		LastHeartbeat:   rs.LastHeartbeat,
		HeartbeatSource: "pipe",
	}
	body.DLPSpoolQuarantined, _ = a.DLP.QuarantinedCount(context.Background())
	body.DLPSpoolQuarantineDropped, _ = a.DLP.QuarantineDroppedCount(context.Background())
	return body
}

// enrolCheckEvery is how often a service that is not enrolled yet looks at state.json.
const enrolCheckEvery = 2 * time.Second

// RunService starts IPC + reconcile loop until ctx is cancelled.
// W6F-INSTALL-R3: on a PC that is not enrolled yet it no longer stops (the installer's readiness
// check needs the service Running with its pipe before anyone can enrol). It serves the pipe and
// waits for the enrolment; nothing else runs until then.
func (a *App) RunService(ctx context.Context) error {
	if a.Clients == nil {
		return fmt.Errorf("swg-agent service: no control-plane client provider")
	}
	go func() {
		if err := a.IPC.Run(ctx); err != nil {
			log.Printf("ipc server: %v", err)
		}
	}()
	if a.Clients.Get() == nil {
		if err := a.waitForEnrolment(ctx); err != nil {
			return err
		}
		if ctx.Err() != nil {
			return nil
		}
	}
	go a.broadcastProxyIntent(ctx)
	a.resumeInflightSoftware()

	log.Printf("swg-agent service starting reconcile every %s", a.Cfg.ReconcileEvery)
	a.Reconciler.Start(ctx)
	<-ctx.Done()
	a.Reconciler.Stop()
	_ = a.DLP.StopSensors(context.Background())
	return nil
}

// stateStamp is what os.Stat says about state.json (no handle is opened on it).
type stateStamp struct {
	exists bool
	size   int64
	mtime  int64
	mode   os.FileMode
}

func statState() (stateStamp, error) {
	fi, err := os.Stat(state.Path())
	if errors.Is(err, os.ErrNotExist) {
		return stateStamp{}, nil
	}
	if err != nil {
		return stateStamp{}, err
	}
	return stateStamp{exists: true, size: fi.Size(), mtime: fi.ModTime().UnixNano(), mode: fi.Mode()}, nil
}

// waitForEnrolment is the service on a PC that is not enrolled yet. Every enrolment (the CLI, run
// by Enroll-SWG-Agent.ps1, the MSI, the setup wizard or by hand) ends in state.json written by
// another process, so the service watches that file: no IPC message, no network call. It reads
// the file only once its stamp is the same on two looks in a row, so it never holds it open while
// the CLI renames its next write over it. It returns nil once the PC is enrolled and the
// control-plane client is wired, or when ctx ends. A state.json it cannot stat, read or parse is an
// error, never "not enrolled".
func (a *App) waitForEnrolment(ctx context.Context) error {
	log.Printf("swg-agent service: not enrolled yet, waiting for the enrolment (pipe up, nothing applied)")
	tick := time.NewTicker(enrolCheckEvery)
	defer tick.Stop()
	var seen, read stateStamp
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		}
		cur, err := statState()
		if err != nil {
			return fmt.Errorf("enrolment state %s: %w", state.Path(), err)
		}
		if cur != seen {
			seen = cur // still changing, or the first look: look again next tick
			continue
		}
		if cur == read {
			continue
		}
		read = cur
		enrolled, err := a.enrolmentOnDisk()
		if err != nil {
			return fmt.Errorf("enrolment state %s: %w", state.Path(), err)
		}
		if enrolled {
			return a.wireEnrolment(ctx)
		}
	}
}

// clearTokenFileCheck vets a state.json that holds a clear device token on a platform with no
// token protector (W6F-INSTALL-R6, Linux: clear_token_unix.go). nil on Windows, where a clear token
// is never taken.
var clearTokenFileCheck func(path string) error

// enrolmentOnDisk says whether state.json holds an enrolment the waiting service may take
// (W6F-INSTALL-R5, F-227). With a token protector (Windows DPAPI, the Linux agent's protector): a
// device_id, a server and the device token only in its protected form (device_token_enc), which must
// open on this machine; `swg-agent-cli enroll` (elevated) writes exactly that. A clear device_token is
// refused and never read through the store: Store.Load would protect it as SYSTEM. Without a
// protector (a platform with none, or tests that clear the hooks): see clearTokenEnrolment. Not enrolled yet is (false, nil); a file it cannot read or parse, or does
// not trust, is an error.
func (a *App) enrolmentOnDisk() (bool, error) {
	raw, err := os.ReadFile(state.Path())
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var f state.File
	if err := json.Unmarshal(raw, &f); err != nil {
		return false, err
	}
	if a.Store == nil || a.Store.UnprotectToken == nil {
		return clearTokenEnrolment(state.Path(), f)
	}
	switch {
	case strings.TrimSpace(f.DeviceToken) != "":
		log.Printf("swg-agent service: state.json holds a clear device_token; only an enrolment by swg-agent-cli (device_token_enc) is taken")
		return false, nil
	case f.DeviceID == "" || f.Server == "" || len(f.DeviceTokenEnc) == 0:
		return false, nil
	}
	tok, err := a.Store.UnprotectToken(f.DeviceTokenEnc)
	if err != nil || len(tok) == 0 {
		log.Printf("swg-agent service: device_token_enc in state.json does not open on this machine (%v); enrolment not taken", err)
		return false, nil
	}
	return true, nil
}

// clearTokenEnrolment is the rule on a platform with no token protector (W6F-INSTALL-R6): the CLI
// can only write the token in clear there, so a device_id, a server and a clear device_token are
// taken only when clearTokenFileCheck trusts the file; a file it does not trust is an error that
// names it. Without such a check nothing is taken.
func clearTokenEnrolment(path string, f state.File) (bool, error) {
	if f.DeviceID == "" || f.Server == "" || strings.TrimSpace(f.DeviceToken) == "" {
		return false, nil
	}
	if clearTokenFileCheck == nil {
		log.Printf("swg-agent service: no token protection on this platform: a clear device_token is not taken")
		return false, nil
	}
	if err := clearTokenFileCheck(path); err != nil {
		return false, err
	}
	return true, nil
}

// wireEnrolment does for an enrolment made while the service waited what New does for a PC
// enrolled at start: the pin, the CA file the trust step checks, then the control-plane client.
func (a *App) wireEnrolment(ctx context.Context) error {
	ensurePin(ctx, a.Store, installDir())
	id, err := a.Store.Load(ctx)
	if err != nil {
		return fmt.Errorf("enrolment state %s: %w", state.Path(), err)
	}
	if a.trust != nil && a.trust.CAPath == "" {
		a.trust.CAPath = a.Cfg.CACertPath
		if a.trust.CAPath == "" {
			a.trust.CAPath = id.CACertPath
		}
	}
	if err := a.rebuildClient(ctx); err != nil {
		return fmt.Errorf("control-plane client after the enrolment: %w", err)
	}
	log.Printf("swg-agent service: enrolled as %s, starting", id.DeviceID)
	return nil
}

func (a *App) resumeInflightSoftware() {
	job, ok := loadSoftwareJob()
	if !ok || !inflightSoftwarePhase(job.Phase) {
		return
	}
	a.setJob(job)
	go func() {
		if err := a.InstallSoftware(context.Background(), job.ID); err != nil {
			a.setJobError(job.ID, err.Error())
			return
		}
		a.finishJob(job.ID)
	}()
}

func (a *App) broadcastProxyIntent(ctx context.Context) {
	push := func() {
		intent, ok := a.proxyIntent()
		if a.IPC == nil || !ok {
			return
		}
		body, _ := json.Marshal(intent)
		a.IPC.Broadcast(ipc.Message{Type: ipc.TypeProxyApplyUser, Body: body})
	}
	push()
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			push()
		}
	}
}

// proxyIntent is the proxy.apply.user payload, and false while no authenticated answer has been
// taken in this run: an empty intent would make the tray clear the user's AutoConfigURL on the word
// of nobody (F-002). The tray still gets its intent only from this pipe payload.
func (a *App) proxyIntent() (ipc.ProxyApplyBody, bool) {
	if a.Reconciler == nil || !a.Reconciler.Admitted() {
		return ipc.ProxyApplyBody{}, false
	}
	return proxyApplyFromDesired(a.Reconciler.LastDesired()), true
}

// HealthSnapshot returns the latest identity for tray UI.
func (a *App) HealthSnapshot() ports.Identity {
	id, _ := a.Store.Load(context.Background())
	return id
}

// EnsureDefaultEnv documents service mode for Windows SCM.
func EnsureDefaultEnv() {
	if os.Getenv("SWG_AGENT_SERVICE") == "" {
		_ = os.Setenv("SWG_AGENT_SERVICE", "1")
	}
}

// Silence unused domain import if health bus typing changes.
var _ = domain.TelemetrySummary{}
