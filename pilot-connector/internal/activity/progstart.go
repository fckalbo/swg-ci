package activity

import (
	"context"
	"errors"
	"log"
	"strings"
	"sync"
	"time"
)

// The program-start source (W7 AS-5, design §3.1): an ETW real-time session on
// Microsoft-Windows-Kernel-Process, a bounded ring, and one low-priority enrichment worker that
// hands KindProgramStart events to the sink the sensor gave Start. The sensor does the gate,
// collapse and cut. The trace API is called only in etw_windows.go, through etwCalls.

// ProgramStartOptions wires the source to the sensor.
type ProgramStartOptions struct {
	// Lost receives the program starts the trace session or the ring lost (Sensor.NoteLost).
	// It is called from the source's own goroutines, never while the sensor's lock is held.
	Lost func(n int64)
	// Wants says whether the sensor would keep a program start of this session and user now
	// (Sensor.Wants). The worker asks before it reads the program's file, so nothing is hashed
	// for a person the sensor does not record. Nil: only session 0 and service accounts are
	// dropped before that.
	Wants func(sessionID int, userSID string) bool
	// Session says whether the sensor records anyone in this session now
	// (Sensor.WantsSession). Only then is the process of a start whose event carries a service
	// SID (an elevated start) opened to read its token user. Nil: such starts are dropped and no
	// process is opened.
	Session func(sessionID int) bool
}

// ErrProgramStartsUnsupported: program starts are recorded on Windows only (design §3.2).
var ErrProgramStartsUnsupported = errors.New("activity: program starts are recorded on Windows only")

// Wants says whether Ingest would keep an event of this kind, session and user now. A hint for
// sources, so they read no file for a person the sensor does not record; Ingest still decides.
func (s *Sensor) Wants(kind string, sessionID int, userSID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.policy.On || s.expired || sessionID <= 0 || serviceSID(userSID) || !knownKinds[kind] || !s.policy.kind(kind) {
		return false
	}
	cur := s.sessions[sessionID]
	return cur != nil && strings.EqualFold(cur.user.SID, userSID) && s.trayAlive(sessionID)
}

// WantsSession says whether Ingest would keep an event of this kind from someone in this session
// now: an enabled person's session whose tray runs. For a source that must open something (the
// new process of an elevated start) to learn the user; Wants still decides on the user.
func (s *Sensor) WantsSession(kind string, sessionID int) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.policy.On || s.expired || sessionID <= 0 || !knownKinds[kind] || !s.policy.kind(kind) {
		return false
	}
	return s.sessions[sessionID] != nil && s.trayAlive(sessionID)
}

// traceBackend owns the trace session.
type traceBackend interface {
	// stopByName stops any session called name (one a crashed service left behind). No such
	// session is not an error.
	stopByName(name string) error
	// begin starts the session, enables the provider, and opens it for c.
	begin(name string, c *startConsumer) (traceRun, error)
}

// traceRun is one started session.
type traceRun interface {
	// consume delivers events to the consumer until the session ends or end is called.
	consume() error
	// lost is the session's lost count so far.
	lost() (uint64, error)
	// end stops the session and closes the consumer; it gives the final lost count.
	end() (uint64, error)
}

const (
	lostQueryEvery = 30 * time.Second
	consumerWait   = 5 * time.Second // how long Stop waits for the consumer to return
)

type programStartSource struct {
	backend     traceBackend
	enr         *enricher
	opts        ProgramStartOptions
	lowPriority func() // run first on the worker's goroutine (Windows: background CPU and I/O)
	ringSize    int
	queryEvery  time.Duration

	mu      sync.Mutex
	run     *startRun
	workers sync.WaitGroup // the enrichment workers, for the tests
}

type startRun struct {
	trace    traceRun
	ring     *startRing
	cons     *startConsumer
	ctx      context.Context
	cancel   context.CancelFunc
	consumed chan struct{} // closed when consume returns

	lossMu   sync.Mutex
	lossSeen uint64
}

func newProgramStartSource(b traceBackend, o enrichOS, opts ProgramStartOptions) *programStartSource {
	return &programStartSource{backend: b, enr: newEnricher(o), opts: opts, ringSize: ringSlots, queryEvery: lostQueryEvery}
}

// Start stops any old session of the same name, starts a new one and the worker. Called by the
// sensor only (sensor.go), with the sensor's lock held: nothing here waits for the worker.
func (p *programStartSource) Start(sink func(Raw)) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.run != nil {
		if p.run.alive() {
			return nil
		}
		p.endLocked() // the session was stopped outside the agent: clean up before a new one
	}
	if err := p.backend.stopByName(SessionName); err != nil {
		return err
	}
	ring := newStartRing(p.ringSize)
	cons := newStartConsumer(ring)
	tr, err := p.backend.begin(SessionName, cons)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	run := &startRun{trace: tr, ring: ring, cons: cons, ctx: ctx, cancel: cancel, consumed: make(chan struct{})}
	go func() {
		defer close(run.consumed)
		if err := tr.consume(); err != nil {
			log.Printf("swg-agent activity: program-start trace ended: %v", err)
		}
	}()
	p.workers.Add(1)
	go p.work(run, sink)
	p.run = run
	return nil
}

// Stop removes the session and ends the worker.
func (p *programStartSource) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.run == nil {
		return nil
	}
	return p.endLocked()
}

// Running is false once the session is gone, also when someone else stopped it (AG-T11).
func (p *programStartSource) Running() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.run != nil && p.run.alive()
}

func (r *startRun) alive() bool {
	select {
	case <-r.consumed:
		return false
	default:
		return true
	}
}

func (p *programStartSource) endLocked() error {
	run := p.run
	p.run = nil
	final, err := run.trace.end() // the stop's own counts, or 0 when it failed
	run.cancel()
	select {
	case <-run.consumed:
	case <-time.After(consumerWait):
		log.Printf("swg-agent activity: the program-start trace consumer did not return after the session stopped")
	}
	n := run.delta(final, true) + run.ring.takeOverflow() + run.cons.unparsed.Swap(0)
	if n > 0 && p.opts.Lost != nil {
		go p.opts.Lost(n) // Stop runs under the sensor's lock: never count from here
	}
	return err
}

// delta turns the session's running lost count into what is new since the last report.
func (r *startRun) delta(total uint64, ok bool) int64 {
	r.lossMu.Lock()
	defer r.lossMu.Unlock()
	if !ok || total <= r.lossSeen {
		return 0
	}
	d := total - r.lossSeen
	r.lossSeen = total
	return int64(d)
}

// work enriches what the ring holds and hands it to the sink, one event at a time.
func (p *programStartSource) work(run *startRun, sink func(Raw)) {
	defer p.workers.Done()
	if p.lowPriority != nil {
		p.lowPriority()
	}
	tick := time.NewTicker(p.queryEvery)
	defer tick.Stop()
	var slot startSlot
	for {
		select {
		case <-run.ctx.Done():
			return
		case <-run.ring.wake:
		case <-tick.C:
			total, err := run.trace.lost()
			p.lost(run.delta(total, err == nil))
		}
		for run.ctx.Err() == nil && run.ring.pop(&slot) {
			r, out := p.enr.programFor(run.ctx, &slot, p.opts.Wants, p.opts.Session)
			switch {
			case out == startLost:
				p.lost(1)
			case out == startKept && run.ctx.Err() == nil:
				sink(r)
			}
		}
		p.lost(run.ring.takeOverflow() + run.cons.unparsed.Swap(0))
	}
}

func (p *programStartSource) lost(n int64) {
	if n > 0 && p.opts.Lost != nil {
		p.opts.Lost(n)
	}
}

// --- The trace session over the trace API ----------------------------------------------------

// etwCalls is the trace API. The real one, in etw_windows.go, is the only code that calls it.
type etwCalls interface {
	startSession(name string, props *sessionProps) (uint64, error)
	controlSession(handle uint64, name string, props *sessionProps, code uint32) error
	enableProvider(handle uint64, e *providerEnable) error
	openConsumer(lf *traceLogfile, c *startConsumer) (uint64, error)
	consumeEvents(handle uint64) error
	closeConsumer(handle uint64) error
}

type etwBackend struct{ api etwCalls }

func (b *etwBackend) stopByName(name string) error {
	err := b.api.controlSession(0, name, controlProps(), controlStop)
	if err != nil && !errors.Is(err, errSessionNotFound) {
		return err
	}
	return nil
}

func (b *etwBackend) begin(name string, c *startConsumer) (traceRun, error) {
	h, err := b.api.startSession(name, startProps())
	if errors.Is(err, errSessionExists) {
		// Started between the stop and now (another copy of the service): stop it once more.
		if err = b.stopByName(name); err == nil {
			h, err = b.api.startSession(name, startProps())
		}
	}
	if err != nil {
		return nil, err
	}
	en := processStartEnable()
	if err := b.api.enableProvider(h, &en); err != nil {
		_ = b.api.controlSession(h, name, controlProps(), controlStop)
		return nil, err
	}
	lf := consumerLogfile(name, 0)
	th, err := b.api.openConsumer(lf, c)
	if err != nil {
		_ = b.api.controlSession(h, name, controlProps(), controlStop)
		return nil, err
	}
	return &etwRun{api: b.api, name: name, session: h, trace: th, lf: lf}, nil
}

type etwRun struct {
	api     etwCalls
	name    string
	session uint64
	trace   uint64
	lf      *traceLogfile // kept alive while the consumer is open

	mu    sync.Mutex
	ended bool
	final uint64
}

func (r *etwRun) consume() error { return r.api.consumeEvents(r.trace) }

func (r *etwRun) lost() (uint64, error) {
	sp := controlProps()
	if err := r.api.controlSession(r.session, r.name, sp, controlQuery); err != nil {
		return 0, err
	}
	return sp.lost(), nil
}

// end stops the session (its last counts come back with the stop), then closes the consumer.
func (r *etwRun) end() (uint64, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.ended {
		return r.final, nil
	}
	r.ended = true
	sp := controlProps()
	stopErr := r.api.controlSession(r.session, r.name, sp, controlStop)
	if errors.Is(stopErr, errSessionNotFound) {
		stopErr = nil // stopped outside the agent already
	}
	closeErr := r.api.closeConsumer(r.trace)
	r.final = sp.lost()
	return r.final, errors.Join(stopErr, closeErr)
}
