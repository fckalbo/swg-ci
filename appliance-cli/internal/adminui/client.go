// Package adminui talks to sidecar GET/PUT /admin/preferences/admin-ui, or, as
// root on an R1 appliance, straight to the host agent's socket (internal/agent).
package adminui

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/agent"
)

// Options for show/set/hatch against the sidecar Admin UI scheme API.
type Options struct {
	BaseURL string
	Token   string
	Scheme  string
	Hours   float64
	Confirm bool
	HTTP    *http.Client
	Stdout  io.Writer
	Stderr  io.Writer

	// AgentSocket and AgentTokenFile override the host agent paths (tests).
	AgentSocket    string
	AgentTokenFile string
}

// agentPaths maps the sidecar API this package calls to the host agent API.
var agentPaths = map[string]string{
	http.MethodGet + " /admin/preferences/admin-ui": "/v1/admin-ui/status",
	http.MethodPut + " /admin/preferences/admin-ui": "/v1/admin-ui/scheme",
}

// agentTarget returns an HTTP client for the host agent socket when this runs
// on the appliance as root (the token file is root-only) and nothing points
// the command at a sidecar. ok is false otherwise.
func (o Options) agentTarget() (client *http.Client, token string, ok bool) {
	if strings.TrimSpace(o.BaseURL) != "" || strings.TrimSpace(o.Token) != "" || strings.TrimSpace(os.Getenv("SWG_ADMIN_URL")) != "" {
		return nil, "", false
	}
	socket, tokenFile := o.AgentSocket, o.AgentTokenFile
	if socket == "" {
		socket = agent.DefaultSocket
	}
	if tokenFile == "" {
		tokenFile = agent.DefaultTokenFile
	}
	if fi, err := os.Stat(socket); err != nil || fi.Mode()&os.ModeSocket == 0 {
		return nil, "", false
	}
	raw, err := os.ReadFile(tokenFile)
	if err != nil || strings.TrimSpace(string(raw)) == "" {
		return nil, "", false
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second}, strings.TrimSpace(string(raw)), true
}

func sidecarBase() string {
	base := strings.TrimSpace(os.Getenv("SWG_ADMIN_URL"))
	if base == "" {
		base = "http://127.0.0.1:8010"
	}
	return strings.TrimRight(base, "/")
}

func bearerToken() string {
	for _, key := range []string{"AMASTAN_ADMIN_TOKEN", "SWG_ADMIN_TOKEN"} {
		if v := strings.TrimSpace(os.Getenv(key)); v != "" {
			return v
		}
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	raw, err := os.ReadFile(home + "/.swg/token")
	if err != nil {
		return ""
	}
	var doc struct {
		Token     string  `json:"token"`
		ExpiresAt float64 `json:"expires_at"`
	}
	if json.Unmarshal(raw, &doc) != nil {
		return ""
	}
	if doc.Token == "" || (doc.ExpiresAt > 0 && doc.ExpiresAt < float64(time.Now().Unix())) {
		return ""
	}
	return strings.TrimSpace(doc.Token)
}

func (o Options) client() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return &http.Client{Timeout: 120 * time.Second}
}

func (o Options) out() io.Writer {
	if o.Stdout != nil {
		return o.Stdout
	}
	return os.Stdout
}

func (o Options) errw() io.Writer {
	if o.Stderr != nil {
		return o.Stderr
	}
	return os.Stderr
}

func (o Options) resolve() (base, token string, err error) {
	base = strings.TrimRight(strings.TrimSpace(o.BaseURL), "/")
	if base == "" {
		base = sidecarBase()
	}
	token = strings.TrimSpace(o.Token)
	if token == "" {
		token = bearerToken()
	}
	if token == "" {
		return "", "", fmt.Errorf("no admin token; set AMASTAN_ADMIN_TOKEN or use: swg-admin show admin-ui")
	}
	return base, token, nil
}

func (o Options) do(method, path string, body any) (int, []byte, error) {
	client, agentToken, viaAgent := o.agentTarget()
	var base, token string
	if viaAgent {
		mapped, ok := agentPaths[method+" "+path]
		if !ok {
			return 0, nil, fmt.Errorf("%s %s has no host agent equivalent", method, path)
		}
		base, path = "http://amastan-agent", mapped
	} else {
		var err error
		if base, token, err = o.resolve(); err != nil {
			return 0, nil, err
		}
		client = o.client()
	}
	var rdr io.Reader
	if body != nil {
		raw, marshalErr := json.Marshal(body)
		if marshalErr != nil {
			return 0, nil, marshalErr
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, base+path, rdr)
	if err != nil {
		return 0, nil, err
	}
	if viaAgent {
		req.Header.Set(agent.TokenHeader, agentToken)
	} else {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	payload, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, payload, nil
}

func printJSON(w io.Writer, raw []byte) {
	var pretty bytes.Buffer
	if json.Indent(&pretty, raw, "", "  ") == nil {
		_, _ = fmt.Fprintln(w, pretty.String())
		return
	}
	_, _ = fmt.Fprintln(w, string(raw))
}

func exitForStatus(code int) int {
	if code >= 200 && code < 300 {
		return 0
	}
	if code == 0 {
		return 2
	}
	return 1
}

// Show prints GET /admin/preferences/admin-ui.
func Show(o Options) int {
	status, payload, err := o.do(http.MethodGet, "/admin/preferences/admin-ui", nil)
	if err != nil {
		_, _ = fmt.Fprintln(o.errw(), "error:", err)
		return 2
	}
	printJSON(o.out(), payload)
	return exitForStatus(status)
}

// SetHTTPS PUTs scheme=https with confirm (a deploy).
func SetHTTPS(o Options) int {
	if strings.ToLower(strings.TrimSpace(o.Scheme)) != "https" {
		_, _ = fmt.Fprintln(o.errw(), "error: HTTP is a timed hatch, not a permanent scheme; use amastan admin-ui hatch --hours N")
		return 2
	}
	if !o.Confirm {
		_, _ = fmt.Fprintln(o.errw(), "error: switching to HTTPS is a deploy; re-run with --confirm")
		return 2
	}
	status, payload, err := o.do(http.MethodPut, "/admin/preferences/admin-ui", map[string]any{
		"scheme":  "https",
		"confirm": true,
	})
	if err != nil {
		_, _ = fmt.Fprintln(o.errw(), "error:", err)
		return 2
	}
	printJSON(o.out(), payload)
	return exitForStatus(status)
}

// Hatch PUTs hatch_hours (0.25–24).
func Hatch(o Options) int {
	if o.Hours < 0.25 || o.Hours > 24 {
		_, _ = fmt.Fprintln(o.errw(), "error: --hours must be between 0.25 and 24")
		return 2
	}
	status, payload, err := o.do(http.MethodPut, "/admin/preferences/admin-ui", map[string]any{
		"hatch_hours": o.Hours,
	})
	if err != nil {
		_, _ = fmt.Fprintln(o.errw(), "error:", err)
		return 2
	}
	printJSON(o.out(), payload)
	return exitForStatus(status)
}
