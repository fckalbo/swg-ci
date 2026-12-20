package tlsbump

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Header names set on every forwarded request.
const (
	HeaderInspected = "X-Amastan-Inspected"
	HeaderClientIP  = "X-Amastan-Client-IP"
)

// Server accepts PROXY-v1-prefixed TLS connections and forwards decrypted
// HTTP/1.1 requests to the inspected upstream.
type Server struct {
	cfg     Config
	minter  *Minter
	log     *log.Logger
	tlsConf *tls.Config
	httpSrv *http.Server
	queue   *connQueue
	proxy   *httputil.ReverseProxy

	mu       sync.Mutex
	ln       net.Listener
	closing  bool
	pending  sync.WaitGroup
	baseCtx  context.Context
	stopBase context.CancelFunc
}

// NewServer wires a Server. logger may be nil (logs go to stderr).
func NewServer(cfg Config, m *Minter, logger *log.Logger) (*Server, error) {
	if m == nil {
		return nil, errors.New("nil minter")
	}
	if cfg.Upstream == nil {
		return nil, errors.New("upstream not configured")
	}
	cfg.applyDefaults()
	if logger == nil {
		logger = log.Default()
	}
	s := &Server{cfg: cfg, minter: m, log: logger, queue: newConnQueue()}
	s.baseCtx, s.stopBase = context.WithCancel(context.Background())
	s.tlsConf = &tls.Config{
		MinVersion:     tls.VersionTLS12,
		NextProtos:     []string{"http/1.1"},
		GetCertificate: m.GetCertificate,
		// Runs right after the ClientHello is parsed, before version and
		// certificate selection, so the SNI is known even for early failures.
		GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			if pc, ok := hi.Conn.(*proxyConn); ok {
				pc.sni = hi.ServerName
			}
			return nil, nil
		},
	}
	s.proxy = newReverseProxy(cfg, logger)
	s.httpSrv = &http.Server{
		Handler:           http.HandlerFunc(s.serveHTTP),
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		ErrorLog:          logger,
		// A non-nil empty map disables HTTP/2; only http/1.1 is offered anyway.
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		ConnContext:  connContext,
	}
	return s, nil
}

// Serve accepts raw TCP connections on ln until Shutdown. It returns nil
// after a clean Shutdown.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		ln.Close()
		return nil
	}
	s.ln = ln
	s.queue.addr = ln.Addr()
	s.mu.Unlock()

	httpErr := make(chan error, 1)
	go func() { httpErr <- s.httpSrv.Serve(s.queue) }()

	var backoff time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if s.isClosing() {
				<-httpErr
				return nil
			}
			if errors.Is(err, net.ErrClosed) {
				s.queue.Close()
				<-httpErr
				return err
			}
			// Transient (e.g. EMFILE): back off like net/http does.
			backoff = min(max(2*backoff, 5*time.Millisecond), time.Second)
			s.log.Printf("tls-bump: accept error: %v; retrying in %s", err, backoff)
			time.Sleep(backoff)
			continue
		}
		backoff = 0
		s.mu.Lock()
		if s.closing {
			s.mu.Unlock()
			c.Close()
			continue
		}
		s.pending.Add(1)
		s.mu.Unlock()
		go s.handleConn(c)
	}
}

func (s *Server) isClosing() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closing
}

// Shutdown stops accepting, aborts connections still in PROXY/TLS setup, and
// waits (until ctx is done) for in-flight HTTP requests to finish.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
	ln := s.ln
	s.mu.Unlock()
	if ln != nil {
		ln.Close()
	}
	s.stopBase()
	s.queue.Close()
	err := s.httpSrv.Shutdown(ctx)
	done := make(chan struct{})
	go func() { s.pending.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		if err == nil {
			err = ctx.Err()
		}
	}
	return err
}

// proxyConn reports the PROXY protocol source as its remote address.
type proxyConn struct {
	net.Conn
	client netip.AddrPort
	sni    string // set during the handshake, read after it in the same goroutine
}

func (c *proxyConn) RemoteAddr() net.Addr { return net.TCPAddrFromAddrPort(c.client) }

func (s *Server) handleConn(c net.Conn) {
	defer s.pending.Done()
	peer := c.RemoteAddr().String()

	_ = c.SetDeadline(time.Now().Add(s.cfg.ProxyHeaderTimeout))
	hdr, err := ReadProxyV1(c)
	if err != nil {
		s.log.Printf("tls-bump: connection rejected peer=%s reason=%q", peer, err.Error())
		c.Close()
		return
	}
	pc := &proxyConn{Conn: c, client: hdr.Src}
	clientIP := hdr.Src.Addr().String()

	_ = c.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	tc := tls.Server(pc, s.tlsConf)
	ctx, cancel := context.WithTimeout(s.baseCtx, s.cfg.HandshakeTimeout)
	err = tc.HandshakeContext(ctx)
	cancel()
	if err != nil {
		s.log.Printf("tls-bump: handshake failed client=%s sni=%q reason=%q", clientIP, pc.sni, err.Error())
		tc.Close()
		return
	}
	_ = c.SetDeadline(time.Time{})
	if !s.queue.push(tc) {
		tc.Close()
	}
}

type ctxKey struct{}

func connContext(ctx context.Context, c net.Conn) context.Context {
	if tc, ok := c.(*tls.Conn); ok {
		if pc, ok := tc.NetConn().(*proxyConn); ok {
			return context.WithValue(ctx, ctxKey{}, pc.client.Addr())
		}
	}
	return ctx
}

func clientIPFrom(ctx context.Context) (netip.Addr, bool) {
	a, ok := ctx.Value(ctxKey{}).(netip.Addr)
	return a, ok && a.IsValid()
}

func (s *Server) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil {
		http.Error(w, "TLS required", http.StatusBadRequest)
		return
	}
	if _, ok := clientIPFrom(r.Context()); !ok {
		http.Error(w, "client address unknown", http.StatusInternalServerError)
		return
	}
	sni := strings.ToLower(r.TLS.ServerName)
	if sni == "" || !strings.EqualFold(requestHostname(r.Host), sni) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusMisdirectedRequest)
		io.WriteString(w, "421 Misdirected Request: Host does not match the TLS server name\n")
		return
	}
	s.proxy.ServeHTTP(w, r)
}

// requestHostname strips any port and IPv6 brackets and one trailing dot.
func requestHostname(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	return strings.TrimSuffix(host, ".")
}

func newReverseProxy(cfg Config, logger *log.Logger) *httputil.ReverseProxy {
	target := cfg.Upstream
	transport := &http.Transport{
		Proxy: nil, // never honour HTTP(S)_PROXY: the upstream is a fixed loopback listener
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          512,
		MaxIdleConnsPerHost:   256,
		IdleConnTimeout:       90 * time.Second,
		ExpectContinueTimeout: time.Second,
		DisableCompression:    true, // pass Content-Encoding through untouched
		ForceAttemptHTTP2:     false,
	}
	return &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			for k := range pr.Out.Header {
				if isAmastanHeader(k) {
					delete(pr.Out.Header, k)
				}
			}
			ip, _ := clientIPFrom(pr.In.Context())
			pr.Out.Header.Set(HeaderInspected, "1")
			pr.Out.Header.Set(HeaderClientIP, ip.String())
			pr.Out.Header.Set("X-Forwarded-For", ip.String())
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
		},
		Transport:     transport,
		FlushInterval: -1,
		ErrorLog:      logger,
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if !errors.Is(err, context.Canceled) {
				logger.Printf("tls-bump: upstream error host=%q reason=%q", r.Host, err.Error())
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			io.WriteString(w, "502 Bad Gateway: inspection upstream unavailable\n")
		},
	}
}

// isAmastanHeader matches X-Amastan-* case-insensitively, also when spelled
// with underscores (some proxies fold "_" into "-").
func isAmastanHeader(k string) bool {
	const p = "x-amastan-"
	if len(k) < len(p) {
		return false
	}
	norm := strings.ToLower(strings.ReplaceAll(k[:len(p)], "_", "-"))
	return norm == p
}

// connQueue is a net.Listener fed with connections that already completed
// the PROXY header and TLS handshake.
type connQueue struct {
	ch   chan net.Conn
	done chan struct{}
	once sync.Once
	addr net.Addr
}

func newConnQueue() *connQueue {
	return &connQueue{ch: make(chan net.Conn), done: make(chan struct{})}
}

func (q *connQueue) push(c net.Conn) bool {
	select {
	case q.ch <- c:
		return true
	case <-q.done:
		return false
	}
}

func (q *connQueue) Accept() (net.Conn, error) {
	select {
	case c := <-q.ch:
		return c, nil
	case <-q.done:
		return nil, net.ErrClosed
	}
}

func (q *connQueue) Close() error {
	q.once.Do(func() { close(q.done) })
	return nil
}

func (q *connQueue) Addr() net.Addr {
	if q.addr == nil {
		return &net.TCPAddr{}
	}
	return q.addr
}

// HealthHandler serves GET /healthz -> 200 "ok" and, when m is not nil,
// GET/HEAD of m's current CRL at its exact path (crl.go); any other path under
// CRLPathPrefix is 404.
func HealthHandler(m *Minter) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, "ok")
	})
	if m == nil {
		return mux
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Ahead of the mux, which would redirect a path with "." or ".."
		// segments to its clean form instead of refusing it.
		if strings.HasPrefix(r.URL.Path, CRLPathPrefix) {
			serveCRL(w, r, m)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func serveCRL(w http.ResponseWriter, r *http.Request, m *Minter) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	// A query string is refused, as by the Envoy :path match and the Wasm.
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		http.NotFound(w, r)
		return
	}
	der, ok, err := m.CRL(r.URL.EscapedPath())
	if !ok {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		m.log.Printf("tls-bump: ERROR CRL unavailable: %v", err)
		http.Error(w, "CRL unavailable", http.StatusServiceUnavailable)
		return
	}
	// Required: the Envoy download scan (pr15_response_scan.lua) also scans
	// a response with no Content-Type; application/pkix-crl is not scanned.
	w.Header().Set("Content-Type", "application/pkix-crl")
	w.Header().Set("Content-Length", strconv.Itoa(len(der)))
	if r.Method == http.MethodGet {
		w.Write(der)
	}
}
