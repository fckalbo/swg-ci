// Package backup talks to the sidecar configuration-backup API (create/list/verify/restore).
// Tokens come from the environment or ~/.swg/token — never from argv.
//
// Local dir-mode verify/create was removed from release builds (W4-B round 7): no operator-facing
// command reached it, and a second verifier that said ok where the API refused is forbidden.
// Integrity and schema checks live only in sidecar/app/backup_api.py.
package backup

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// Options for amastan backup subcommands (API client only).
type Options struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
	Stdout  io.Writer
	Stderr  io.Writer
	Confirm bool
}

func sidecarBase() string {
	base := strings.TrimSpace(os.Getenv("SWG_ADMIN_URL"))
	if base == "" {
		base = strings.TrimSpace(os.Getenv("SIDECAR_URL"))
	}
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

func (o Options) client() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return &http.Client{Timeout: 120 * time.Second}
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
		return "", "", fmt.Errorf("no admin token; set AMASTAN_ADMIN_TOKEN (never pass passwords on argv)")
	}
	return base, token, nil
}

func (o Options) do(method, path string, body any) (int, []byte, error) {
	base, token, err := o.resolve()
	if err != nil {
		return 0, nil, err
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
	req.Header.Set("Authorization", "Bearer "+token)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := o.client().Do(req)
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

// Create calls POST /api/backup/create.
func Create(o Options) int {
	status, payload, err := o.do(http.MethodPost, "/api/backup/create", map[string]any{})
	if err != nil {
		_, _ = fmt.Fprintln(o.errw(), "error:", err)
		return 2
	}
	printJSON(o.out(), payload)
	return exitForStatus(status)
}

// List calls GET /api/backups.
func List(o Options) int {
	status, payload, err := o.do(http.MethodGet, "/api/backups", nil)
	if err != nil {
		_, _ = fmt.Fprintln(o.errw(), "error:", err)
		return 2
	}
	printJSON(o.out(), payload)
	return exitForStatus(status)
}

// Verify calls POST /api/backup/verify.
func Verify(o Options, filename string) int {
	filename = strings.TrimSpace(filename)
	if filename == "" {
		_, _ = fmt.Fprintln(o.errw(), "error: filename required")
		return 2
	}
	status, payload, err := o.do(http.MethodPost, "/api/backup/verify", map[string]any{
		"filename": filename,
	})
	if err != nil {
		_, _ = fmt.Fprintln(o.errw(), "error:", err)
		return 2
	}
	printJSON(o.out(), payload)
	return exitForStatus(status)
}

// Restore calls POST /api/backup/restore (requires --confirm).
func Restore(o Options, filename string) int {
	filename = strings.TrimSpace(filename)
	if filename == "" {
		_, _ = fmt.Fprintln(o.errw(), "error: filename required")
		return 2
	}
	if !o.Confirm {
		_, _ = fmt.Fprintln(o.errw(), "error: restore is destructive; re-run with --confirm")
		return 2
	}
	status, payload, err := o.do(http.MethodPost, "/api/backup/restore", map[string]any{
		"filename": filename,
		"confirm":  true,
	})
	if err != nil {
		_, _ = fmt.Fprintln(o.errw(), "error:", err)
		return 2
	}
	printJSON(o.out(), payload)
	return exitForStatus(status)
}
