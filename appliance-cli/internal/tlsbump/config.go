// Package tlsbump implements amastan-tls-bump: the HTTPS inspection terminator.
//
// Envoy routes CONNECT tunnels that must be inspected to this service and
// prepends a PROXY protocol v1 line carrying the real client address. The
// service terminates the client's TLS with a leaf minted on the fly for the
// SNI name (signed by the appliance CA), then forwards every decrypted
// HTTP/1.1 request as plain HTTP to a loopback-only Envoy listener that
// applies policy and makes the verified TLS connection to the real site.
package tlsbump

import (
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Defaults for the environment contract.
const (
	DefaultListen       = ":8444"
	DefaultHealthListen = ":8445"
	DefaultCACert       = "/certs/ca.crt"
	DefaultCAKey        = "/certs/ca.key"
	DefaultUpstream     = "http://envoy-a:10001"
	DefaultLeafDays     = 7
	MaxLeafDays         = 365

	DefaultProxyHeaderTimeout = 5 * time.Second
	DefaultHandshakeTimeout   = 10 * time.Second
	DefaultIdleTimeout        = 120 * time.Second
	DefaultReadHeaderTimeout  = 30 * time.Second
)

// Config is the runtime configuration. Only the fields read from the
// environment are part of the operator contract; the timeouts exist so tests
// can shorten them.
type Config struct {
	Listen       string   // BUMP_LISTEN
	HealthListen string   // BUMP_HEALTH_LISTEN
	CACertPath   string   // BUMP_CA_CERT
	CAKeyPath    string   // BUMP_CA_KEY
	Upstream     *url.URL // BUMP_UPSTREAM
	LeafDays     int      // BUMP_LEAF_DAYS
	// CRLHost is BUMP_CRL_HOST (the data address) when BUMP_CRL is on; ""
	// (unset, or BUMP_CRL=off) means leaves carry no CRL Distribution Point.
	CRLHost string

	ProxyHeaderTimeout time.Duration
	HandshakeTimeout   time.Duration
	IdleTimeout        time.Duration
	ReadHeaderTimeout  time.Duration
}

// ConfigFromEnv builds a Config from BUMP_* variables read through getenv.
func ConfigFromEnv(getenv func(string) string) (Config, error) {
	get := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	cfg := Config{
		Listen:             get("BUMP_LISTEN", DefaultListen),
		HealthListen:       get("BUMP_HEALTH_LISTEN", DefaultHealthListen),
		CACertPath:         get("BUMP_CA_CERT", DefaultCACert),
		CAKeyPath:          get("BUMP_CA_KEY", DefaultCAKey),
		ProxyHeaderTimeout: DefaultProxyHeaderTimeout,
		HandshakeTimeout:   DefaultHandshakeTimeout,
		IdleTimeout:        DefaultIdleTimeout,
		ReadHeaderTimeout:  DefaultReadHeaderTimeout,
	}
	days := get("BUMP_LEAF_DAYS", strconv.Itoa(DefaultLeafDays))
	n, err := strconv.Atoi(days)
	if err != nil || n < 1 || n > MaxLeafDays {
		return Config{}, fmt.Errorf("BUMP_LEAF_DAYS must be an integer 1..%d, got %q", MaxLeafDays, days)
	}
	cfg.LeafDays = n
	switch crl := strings.ToLower(get("BUMP_CRL", "on")); crl {
	case "off":
	case "on":
		host := get("BUMP_CRL_HOST", "")
		if host != "" {
			if err := checkCRLHost(host); err != nil {
				return Config{}, fmt.Errorf("BUMP_CRL_HOST %w", err)
			}
		}
		cfg.CRLHost = host
	default:
		return Config{}, fmt.Errorf("BUMP_CRL must be on or off, got %q", crl)
	}
	u, err := ParseUpstream(get("BUMP_UPSTREAM", DefaultUpstream))
	if err != nil {
		return Config{}, fmt.Errorf("BUMP_UPSTREAM: %w", err)
	}
	cfg.Upstream = u
	return cfg, nil
}

// ParseUpstream accepts only a plain http:// origin (optionally with a base
// path); the inspected Envoy listener speaks cleartext HTTP on loopback.
func ParseUpstream(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("scheme must be http, got %q", u.Scheme)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("host is required")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("must not carry userinfo, query or fragment")
	}
	return u, nil
}

// checkCRLHost accepts only a dotted-quad IPv4 literal that is neither
// loopback nor unspecified: the data address PCs reach on port 80.
func checkCRLHost(host string) error {
	a, err := netip.ParseAddr(host)
	if err != nil || !a.Is4() || a.String() != host {
		return fmt.Errorf("must be an IPv4 address literal, got %q", host)
	}
	if a.IsLoopback() || a.IsUnspecified() {
		return fmt.Errorf("must not be a loopback or unspecified address, got %q", host)
	}
	return nil
}

func (c *Config) applyDefaults() {
	if c.LeafDays <= 0 {
		c.LeafDays = DefaultLeafDays
	}
	if c.ProxyHeaderTimeout <= 0 {
		c.ProxyHeaderTimeout = DefaultProxyHeaderTimeout
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = DefaultHandshakeTimeout
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = DefaultIdleTimeout
	}
	if c.ReadHeaderTimeout <= 0 {
		c.ReadHeaderTimeout = DefaultReadHeaderTimeout
	}
}
