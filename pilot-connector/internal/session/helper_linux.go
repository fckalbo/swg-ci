//go:build linux

package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ca"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp/channels"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// Conn is the helper's connection to the agent service.
type Conn interface {
	Call(msg ipc.Message) error
	Close() error
	ServerUID() uint32 // the listening process's uid, from the kernel (SO_PEERCRED)
	SetOnNotify(fn func(ipc.Message))
}

type ipcConn struct{ c *ipc.Client }

func (c ipcConn) Call(m ipc.Message) error             { return c.c.Call(m) }
func (c ipcConn) Close() error                         { return c.c.Close() }
func (c ipcConn) ServerUID() uint32                    { return c.c.Server.UID }
func (c ipcConn) SetOnNotify(fn func(msg ipc.Message)) { c.c.SetOnNotify(fn) }

// DialSocket connects to the agent socket with L1's Dial (which already refuses a server that is
// neither root nor this user; the helper then insists on root).
func DialSocket(path string) func(ctx context.Context) (Conn, error) {
	return func(ctx context.Context) (Conn, error) {
		c, err := ipc.Dial(ctx, path)
		if err != nil {
			return nil, err
		}
		return ipcConn{c}, nil
	}
}

// JustifyMethodDialog marks a justify answer a person gave in the Linux dialog (the Windows
// dashboard says "dashboard"; the unattended fallback stays ipc.JustifyMethodAutoUnattended).
const JustifyMethodDialog = "dialog"

const (
	defaultEvery       = 45 * time.Second // hello, NSS order and health: the service's reconcile period
	defaultRetry       = 3 * time.Second
	defaultJustifyWait = 2 * time.Minute // the service's own fallback (app.promptJustify)
	nssTimeout         = 2 * time.Minute
	rbiTimeout         = 30 * time.Second
	maxJustification   = 2000
)

// ErrRoot: the helper is the user's, never root's (an RBI open as root would run the browser as
// root; the NSS order would write root-owned files into a user's database).
var ErrRoot = errors.New("the session helper runs as the signed-in user, never as root")

// Helper is one desktop session's helper.
type Helper struct {
	Sys       Sys
	Dial      func(ctx context.Context) (Conn, error)
	ServerUID uint32 // the service must run as this uid: 0
	// ApplyNSS runs the trust area's order on the user's own NSS databases (ca.ApplyNSS).
	ApplyNSS    func(ctx context.Context, home string, order ca.NSSOrder) ca.NSSReport
	Lang        Lang
	BundleDir   string
	Every       time.Duration
	Retry       time.Duration
	JustifyWait time.Duration
	Log         *log.Logger
	// AutoEnrol opens the enrolment window once when the service says this PC is not enrolled.
	AutoEnrol bool
	// Clipboard runs the DLP clipboard channel on each service connection until ctx ends (L5's
	// channels.RunSessionClipboard: X11 only; on Wayland it reports dlp_clipboard:unsupported_wayland).
	Clipboard func(ctx context.Context, c channels.Caller)

	env Env

	mu            sync.Mutex
	conn          Conn
	lastOverall   string
	notEnrolled   bool
	serviceDown   bool
	enrolOpened   bool
	proxy         *ipc.ProxyApplyBody
	nssMu         sync.Mutex
	work          sync.WaitGroup
	enrolInFlight sync.Mutex
}

func (h *Helper) defaults() {
	if h.Every <= 0 {
		h.Every = defaultEvery
	}
	if h.Retry <= 0 {
		h.Retry = defaultRetry
	}
	if h.JustifyWait <= 0 {
		h.JustifyWait = defaultJustifyWait
	}
	if h.Log == nil {
		h.Log = log.New(io.Discard, "", 0)
	}
	if h.Clipboard == nil {
		h.Clipboard = channels.RunSessionClipboard
	}
	if h.ApplyNSS == nil {
		h.ApplyNSS = func(ctx context.Context, home string, order ca.NSSOrder) ca.NSSReport {
			return ca.ApplyNSS(ctx, ca.ExecCertutil{}, home, order)
		}
	}
}

// Env is what Run found in the session (valid once Run started).
func (h *Helper) Env() Env {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.env
}

// ProxyIntent is the last proxy.apply.user payload: shown, never applied (the network area
// applies the proxy machine-wide on Linux) and never read from the desktop's settings.
func (h *Helper) ProxyIntent() *ipc.ProxyApplyBody {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.proxy
}

// Wait waits for the work started by messages (dialogs, opens, NSS runs) to end.
func (h *Helper) Wait() { h.work.Wait() }

// Run connects to the service and serves it until ctx ends, reconnecting when the service restarts.
func (h *Helper) Run(ctx context.Context) error {
	if h.Sys.Geteuid() == 0 {
		return ErrRoot
	}
	h.defaults()
	env := Detect(ctx, h.Sys)
	h.mu.Lock()
	h.env = env
	h.mu.Unlock()
	h.Log.Printf("session helper: status=%s tray=%s session=%q codes=%v", env.Hello.Status, env.Hello.TrayReason, env.Hello.SessionType, env.Hello.Codes)
	for ctx.Err() == nil {
		c, err := h.Dial(ctx)
		switch {
		case err != nil:
			h.serviceUnreachable(ctx, err)
		case c.ServerUID() != h.ServerUID:
			_ = c.Close()
			h.Log.Printf("session helper: %v", fmt.Errorf("the agent socket is served by uid %d, not by root: refused, no order taken", c.ServerUID()))
		default:
			h.serve(ctx, c)
		}
		select {
		case <-ctx.Done():
		case <-time.After(h.Retry):
		}
	}
	return nil
}

func (h *Helper) serviceUnreachable(ctx context.Context, err error) {
	h.mu.Lock()
	first := !h.serviceDown
	h.serviceDown = true
	h.mu.Unlock()
	if first {
		h.Log.Printf("session helper: agent service not reachable: %v", err)
		notify(ctx, h.Sys, h.env, h.Lang, h.Lang.T("notify.serviceDown"))
	}
}

func (h *Helper) serve(ctx context.Context, c Conn) {
	h.mu.Lock()
	h.conn = c
	h.serviceDown = false
	h.mu.Unlock()
	defer func() {
		h.mu.Lock()
		if h.conn == c {
			h.conn = nil
		}
		h.mu.Unlock()
		_ = c.Close()
	}()
	c.SetOnNotify(func(m ipc.Message) { h.handle(ctx, m) })
	// The clipboard watch reports on this connection; it stops (and is waited for) before the
	// connection closes, and starts again on the next one.
	clipCtx, stopClip := context.WithCancel(ctx)
	clipDone := make(chan struct{})
	go func() {
		defer close(clipDone)
		h.Clipboard(clipCtx, c)
	}()
	defer func() {
		stopClip()
		<-clipDone
	}()
	tick := time.NewTicker(h.Every)
	defer tick.Stop()
	for {
		if err := h.sayHello(c); err != nil {
			h.Log.Printf("session helper: connection to the service lost: %v", err)
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// sayHello: what this session can do, then the NSS order and the health, every period (the hello
// is also how the service knows the helper is alive).
func (h *Helper) sayHello(c Conn) error {
	body, _ := json.Marshal(h.env.Hello)
	for _, m := range []ipc.Message{
		{Type: ipc.TypeSessionHello, ID: "hello", Body: body},
		{Type: ipc.TypeTrustNSSGet, ID: "nss"},
		{Type: ipc.TypeHealthGet, ID: "health"},
	} {
		if err := c.Call(m); err != nil {
			return err
		}
	}
	return nil
}

func (h *Helper) send(m ipc.Message) error {
	h.mu.Lock()
	c := h.conn
	h.mu.Unlock()
	if c == nil {
		return errors.New("not connected to the agent service")
	}
	return c.Call(m)
}

func (h *Helper) handle(ctx context.Context, m ipc.Message) {
	switch m.Type {
	case ipc.TypeTrustNSSOrder:
		var order ca.NSSOrder
		if json.Unmarshal(m.Body, &order) != nil {
			return
		}
		h.goWork(func() { h.runNSS(ctx, order) })
	case ipc.TypeDLPJustifyReq:
		var req ipc.JustifyReq
		if json.Unmarshal(m.Body, &req) != nil || req.CorrelationID == "" {
			return
		}
		h.goWork(func() { h.justify(ctx, req) })
	case ipc.TypeRBIOpen:
		var req ipc.RBIOpen
		if json.Unmarshal(m.Body, &req) != nil || req.ID == "" {
			return
		}
		h.goWork(func() { h.openRBI(ctx, req) })
	case ipc.TypeHealth:
		var hb ipc.HealthBody
		if json.Unmarshal(m.Body, &hb) == nil {
			h.onHealth(ctx, hb)
		}
	case ipc.TypeProxyApplyUser:
		var p ipc.ProxyApplyBody
		if json.Unmarshal(m.Body, &p) == nil {
			h.mu.Lock()
			h.proxy = &p
			h.mu.Unlock()
		}
	case ipc.TypeError:
		h.Log.Printf("session helper: the service answered an error to %q: %s", m.ID, plain(string(m.Body), 300))
	}
}

func (h *Helper) goWork(fn func()) {
	h.work.Add(1)
	go func() {
		defer h.work.Done()
		fn()
	}()
}

// runNSS: the trust area's order on this user's own NSS databases, then the report. One at a time.
func (h *Helper) runNSS(ctx context.Context, order ca.NSSOrder) {
	h.nssMu.Lock()
	defer h.nssMu.Unlock()
	home, err := h.Sys.Home()
	if err != nil || home == "" {
		h.Log.Printf("session helper: NSS order not run: no home directory (%v)", err)
		return
	}
	ctx, cancel := context.WithTimeout(ctx, nssTimeout)
	defer cancel()
	rep := h.ApplyNSS(ctx, home, order)
	body, err := json.Marshal(rep)
	if err != nil {
		return
	}
	if err := h.send(ipc.Message{Type: ipc.TypeTrustNSSReport, ID: "nss-report", Body: body}); err != nil {
		h.Log.Printf("session helper: NSS report not sent: %v", err)
	}
}

func (h *Helper) answerJustify(resp ipc.JustifyResp) {
	body, _ := json.Marshal(resp)
	if err := h.send(ipc.Message{Type: ipc.TypeDLPJustifyResp, Body: body}); err != nil {
		h.Log.Printf("session helper: justify answer not sent: %v", err)
	}
}

// justify asks the user for a business reason, as the Windows dashboard does: Submit (a reason is
// required), Deny, or Close (no answer: the service's 2-minute fallback, auto_unattended, decides).
// When no dialog can be shown the answer is auto_unattended at once (Windows: no dashboard).
func (h *Helper) justify(ctx context.Context, req ipc.JustifyReq) {
	l := h.Lang
	if !h.env.Display || !h.env.Dialogs {
		h.answerJustify(ipc.UnattendedJustify(req.CorrelationID))
		notify(ctx, h.Sys, h.env, l, l.T("justify.noDialog", "zenity"))
		return
	}
	ctx, cancel := context.WithTimeout(ctx, h.JustifyWait)
	defer cancel()
	deadline, _ := ctx.Deadline()
	msg := plain(req.Message, 300)
	note := ""
	for {
		left := int(time.Until(deadline).Seconds())
		if left < 1 {
			return
		}
		text := l.T("justify.body", msg)
		if note != "" {
			text = note + "\n\n" + text
		}
		res, err := h.Sys.Run(ctx, Cmd{Path: zenityTool, Env: zenityEnv(l), Args: []string{
			"--entry", "--no-markup", "--title=" + l.T("justify.title"), "--text=" + text, "--width=480",
			"--ok-label=" + l.T("btn.submit"), "--extra-button=" + l.T("btn.deny"),
			"--cancel-label=" + l.T("btn.close"), "--timeout=" + strconv.Itoa(left),
		}})
		if ctx.Err() != nil {
			return // two minutes: the service answers auto_unattended itself
		}
		if err != nil {
			h.answerJustify(ipc.UnattendedJustify(req.CorrelationID))
			return
		}
		out := strings.TrimSpace(string(res.Stdout))
		switch res.Exit {
		case 0:
			if out == "" {
				note = l.T("justify.empty")
				continue
			}
			h.answerJustify(ipc.JustifyResp{CorrelationID: req.CorrelationID, Approved: true,
				Justification: plain(out, maxJustification), Method: JustifyMethodDialog})
			return
		case 1:
			if out == l.T("btn.deny") {
				h.answerJustify(ipc.JustifyResp{CorrelationID: req.CorrelationID, Approved: false, Method: JustifyMethodDialog})
			}
			return // closed: no answer, as when the Windows dashboard is closed
		case 5:
			return // zenity's own timeout (the same two minutes)
		default:
			h.answerJustify(ipc.UnattendedJustify(req.CorrelationID))
			return
		}
	}
}

// checkOpenURL: only an http(s) URL with a host, no spaces or control characters (xdg-open would
// also open files and other schemes; a leading "-" would be an option).
func checkOpenURL(raw string) error {
	if raw == "" || len(raw) > 4096 || strings.ContainsAny(raw, " \t\r\n\x00") {
		return errors.New("refused: not a single http(s) URL")
	}
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			return errors.New("refused: control character in the URL")
		}
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.User != nil {
		return errors.New("refused: only http(s) URLs with a host are opened")
	}
	return nil
}

// openRBI opens the safe-browsing URL in this user's session with xdg-open, and says whether it
// worked (the service retries the launch when it did not).
func (h *Helper) openRBI(ctx context.Context, req ipc.RBIOpen) {
	res := ipc.RBIOpenResult{ID: req.ID}
	switch err := checkOpenURL(req.URL); {
	case err != nil:
		res.Error = err.Error()
	case !h.env.Display:
		res.Error = "no graphical session to open it in"
	case !h.Sys.Have(xdgOpenTool):
		res.Error = "xdg-open is not installed (package xdg-utils)"
	default:
		ctx, cancel := context.WithTimeout(ctx, rbiTimeout)
		out, err := h.Sys.Run(ctx, Cmd{Path: xdgOpenTool, Args: []string{req.URL}})
		cancel()
		switch {
		case err != nil:
			res.Error = "xdg-open: " + err.Error()
		case out.Exit != 0:
			res.Error = fmt.Sprintf("xdg-open exited %d: %s", out.Exit, plain(strings.TrimSpace(string(out.Stderr)), 300))
		default:
			res.OK = true
		}
	}
	body, _ := json.Marshal(res)
	if err := h.send(ipc.Message{Type: ipc.TypeRBIOpenResult, ID: req.ID, Body: body}); err != nil {
		h.Log.Printf("session helper: RBI result not sent: %v", err)
	}
}

// onHealth notifies when the service's overall status changes, and once when the PC is not
// enrolled (then, if asked, opens the enrolment window once).
func (h *Helper) onHealth(ctx context.Context, hb ipc.HealthBody) {
	h.mu.Lock()
	var body string
	openEnrol := false
	if hb.DeviceID == "" {
		if !h.notEnrolled {
			body = h.Lang.T("notify.notEnrolled")
			if h.AutoEnrol && !h.enrolOpened {
				h.enrolOpened, openEnrol = true, true
			}
		}
		h.notEnrolled = true
		h.lastOverall = ""
	} else {
		h.notEnrolled = false
		overall := hb.Overall
		if overall != "" && overall != h.lastOverall {
			body = h.Lang.T("notify.changed", overall)
			h.lastOverall = overall
		}
	}
	h.mu.Unlock()
	if body != "" {
		notify(ctx, h.Sys, h.env, h.Lang, body)
	}
	if openEnrol && h.env.Display && h.env.Dialogs {
		h.goWork(func() {
			if !h.enrolInFlight.TryLock() {
				return
			}
			defer h.enrolInFlight.Unlock()
			_ = h.Enrol(ctx, io.Discard)
		})
	}
}
