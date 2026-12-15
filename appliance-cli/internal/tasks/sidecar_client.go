package tasks

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// SidecarListResult is the outcome of asking the Tasks API for sidecar tasks.
type SidecarListResult struct {
	Records   []Record
	Known     bool
	Message   string // set when Known is false (e.g. "sidecar tasks: not known")
	HTTPError error
}

func sidecarBase() string {
	base := strings.TrimSpace(os.Getenv("SWG_ADMIN_URL"))
	if base == "" {
		base = "http://127.0.0.1:8010"
	}
	return strings.TrimRight(base, "/")
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// bearerURLAllowed refuses sending the admin Bearer token over plain HTTP to a
// non-loopback host. HTTPS is allowed anywhere; http is allowed only for
// 127.0.0.0/8, ::1, and localhost.
func bearerURLAllowed(raw string) (ok bool, hostForMsg string) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false, raw
	}
	host := u.Hostname()
	if host == "" {
		host = u.Host
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "https" {
		return true, host
	}
	if scheme == "http" && isLoopbackHost(host) {
		return true, host
	}
	return false, host
}

// Same token resolution as internal/adminui (no new auth path; token never printed).
func sidecarBearerToken() string {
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

// FetchSidecarTasks GETs /api/v1/tasks using the existing admin token env/files.
// On any auth/transport/API failure it returns Known=false with Message "sidecar tasks: not known".
func FetchSidecarTasks(state, since string, mine bool, httpClient *http.Client) SidecarListResult {
	token := sidecarBearerToken()
	if token == "" {
		return SidecarListResult{Known: false, Message: "sidecar tasks: not known"}
	}
	base := sidecarBase()
	if ok, host := bearerURLAllowed(base); !ok {
		return SidecarListResult{
			Known:   false,
			Message: fmt.Sprintf("sidecar tasks: not known (refusing to send token over plain http to %s)", host),
		}
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	q := url.Values{}
	if state != "" {
		q.Set("state", state)
	}
	if since != "" {
		q.Set("since", since)
	}
	if mine {
		q.Set("mine", "true")
	}
	endpoint := base + "/api/v1/tasks"
	if enc := q.Encode(); enc != "" {
		endpoint += "?" + enc
	}
	req, err := http.NewRequest(http.MethodGet, endpoint, nil)
	if err != nil {
		return SidecarListResult{Known: false, Message: "sidecar tasks: not known", HTTPError: err}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := httpClient.Do(req)
	if err != nil {
		return SidecarListResult{Known: false, Message: "sidecar tasks: not known", HTTPError: err}
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SidecarListResult{Known: false, Message: "sidecar tasks: not known", HTTPError: fmt.Errorf("status %d", resp.StatusCode)}
	}
	var payload struct {
		Items []Record `json:"items"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return SidecarListResult{Known: false, Message: "sidecar tasks: not known", HTTPError: err}
	}
	for i := range payload.Items {
		RedactRecord(&payload.Items[i])
		if payload.Items[i].Source == "" {
			payload.Items[i].Source = "sidecar"
		}
	}
	return SidecarListResult{Records: payload.Items, Known: true}
}

// CurrentStepIndex returns 1-based index of the current step, or count of done+1, min 1.
func CurrentStepIndex(steps []Step) int {
	if len(steps) == 0 {
		return 1
	}
	for i, st := range steps {
		if st.State == "current" {
			return i + 1
		}
	}
	done := 0
	for _, st := range steps {
		if st.State == "done" {
			done++
		}
	}
	n := done + 1
	if n > len(steps) {
		n = len(steps)
	}
	if n < 1 {
		return 1
	}
	return n
}
