//go:build windows

package tray

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"sync"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/controlplane"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/diagnostics"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/engine/software"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/hiddenexec"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/identity"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

//go:embed dashboard.html
var dashboardHTML []byte

//go:embed amastan-mark.png
var dashboardLogo []byte

var (
	dashboardOnce sync.Once
	dashboardPort int
	// noticeKey is a random path part, new at each tray start, so only the window this tray
	// opened can show the notice or acknowledge it (another local process cannot guess the URL).
	noticeKey = newNoticeKey()
)

func newNoticeKey() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return hex.EncodeToString(b[:])
}

// OpenDashboard opens the agent troubleshooting window (local UI + scan API).
func OpenDashboard() {
	openDashboard("")
}

// OpenDashboardSoftware opens the local window on the Software section.
func OpenDashboardSoftware() {
	openDashboard("#software")
}

// OpenDashboardJustify opens the local window on the DLP justification form.
func OpenDashboardJustify() {
	openDashboard("#justify")
}

// OpenDashboardNotice opens the activity record notice (W7 AS-7) when the service has one for
// this session's person.
func OpenDashboardNotice() {
	mu.Lock()
	_, ok := noticeOf(lastActivity)
	mu.Unlock()
	if !ok || noticeKey == "" {
		return
	}
	openDashboard("notice/" + noticeKey)
}

func openDashboard(hash string) {
	dashboardOnce.Do(startDashboardServer)
	go openDashboardWindow(hash)
}

func startDashboardServer() {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write(dashboardHTML)
	})
	mux.HandleFunc("/amastan-mark.png", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/png")
		_, _ = w.Write(dashboardLogo)
	})
	mux.HandleFunc("/api/scan", func(w http.ResponseWriter, r *http.Request) {
		report := diagnostics.Scan()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(report)
	})
	mux.HandleFunc("/api/software", handleSoftwareAPI)
	mux.HandleFunc("/api/software/job", handleSoftwareJobAPI)
	mux.HandleFunc("/api/justify", handleJustifyAPI)
	mux.HandleFunc("/api/justify/pending", handleJustifyPendingAPI)
	if noticeKey != "" {
		mux.HandleFunc("/notice/"+noticeKey, handleNoticePage)
		mux.HandleFunc("/notice/"+noticeKey+"/ack", handleNoticeAck)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return
	}
	dashboardPort = ln.Addr().(*net.TCPAddr).Port
	go func() { _ = http.Serve(ln, mux) }()
}

func handleSoftwareAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method == http.MethodPost {
		var req ipc.SoftwareInstallBody
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		c := ipcClient
		mu.Unlock()
		if c == nil {
			http.Error(w, "agent service not connected", http.StatusServiceUnavailable)
			return
		}
		body, _ := json.Marshal(req)
		if err := c.Call(ipc.Message{Type: ipc.TypeSoftwareInstall, Body: body}); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		mu.Lock()
		lastJob = ipc.SoftwareJob{ID: req.ID, Phase: "queued", Percent: 0}
		mu.Unlock()
		_, _ = w.Write([]byte(`{"ok":true}`))
		return
	}
	ctx := context.Background()
	store := identity.NewStore()
	id, err := store.Load(ctx)
	if err != nil || id.DeviceToken == "" || id.Server == "" {
		http.Error(w, "not enrolled", http.StatusConflict)
		return
	}
	client, err := controlplane.New(id.Server, id.CACertPath)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	desired, err := client.FetchDesiredState(ctx, id.DeviceToken)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	body := ipc.SoftwareBody{Available: []ipc.SoftwareRow{}, Assigned: []ipc.SoftwareRow{}, Installed: []ipc.SoftwareRow{}}
	for _, row := range desired.Software.Available {
		body.Available = append(body.Available, ipc.SoftwareRow{ID: row.ID, Version: row.Version, SHA256: row.SHA256, URL: row.URL})
	}
	for _, row := range desired.Software.Browsers {
		body.Assigned = append(body.Assigned, ipc.SoftwareRow{ID: row.ID, Version: row.Version, SHA256: row.SHA256, URL: row.URL})
	}
	if installed, err := software.NewEnforcer(nil).ObserveInstalled(ctx); err == nil {
		for _, row := range installed {
			body.Installed = append(body.Installed, ipc.SoftwareRow{ID: row.ID, Version: row.Version})
		}
	}
	_ = json.NewEncoder(w).Encode(body)
}

func handleSoftwareJobAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	mu.Lock()
	c := ipcClient
	mu.Unlock()
	if c != nil {
		_ = c.Call(ipc.Message{Type: ipc.TypeSoftwareJobGet, ID: "job-1"})
	}
	mu.Lock()
	job := lastJob
	mu.Unlock()
	_ = json.NewEncoder(w).Encode(job)
}

func handleJustifyPendingAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	mu.Lock()
	req := pendingJustify
	mu.Unlock()
	_ = json.NewEncoder(w).Encode(req)
}

func handleJustifyAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var resp ipc.JustifyResp
	if json.NewDecoder(r.Body).Decode(&resp) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if resp.CorrelationID == "" {
		http.Error(w, "correlation_id required", http.StatusBadRequest)
		return
	}
	if resp.Method == "" {
		resp.Method = "dashboard"
	}
	resp, refusal := checkJustifyReply(resp)
	if refusal != "" {
		http.Error(w, refusal, http.StatusBadRequest)
		return
	}
	mu.Lock()
	c := ipcClient
	mu.Unlock()
	if c == nil {
		http.Error(w, "agent service not connected", http.StatusServiceUnavailable)
		return
	}
	body, _ := json.Marshal(resp)
	if err := c.Call(ipc.Message{Type: ipc.TypeDLPJustifyResp, Body: body}); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	_, _ = w.Write([]byte(`{"ok":true}`))
}

// handleNoticePage shows the notice the service last sent for this session, or 404 when there is
// none (off, armed with this person unlisted, expired). Its button sends the ack only while the
// service says the notice is pending; otherwise it only closes.
func handleNoticePage(w http.ResponseWriter, r *http.Request) {
	mu.Lock()
	n, ok := noticeOf(lastActivity)
	pending := ok && lastActivity.NoticePending
	mu.Unlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	page, err := renderNotice(n, pending, "/notice/"+noticeKey+"/ack")
	if err != nil {
		http.Error(w, "notice", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(page)
}

// handleNoticeAck is the notice's button. It sends activity.notice.ack {version} only when the
// service says this session waits for that version; the service checks it again and takes the
// session from this process, not from the message. 409: the page is out of date (reload it).
func handleNoticeAck(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	var req ipc.ActivityNoticeAck
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	mu.Lock()
	send, stale := ackFor(lastActivity, req.Version)
	c := ipcClient
	mu.Unlock()
	if stale {
		http.Error(w, "the notice changed", http.StatusConflict)
		return
	}
	if send {
		if c == nil {
			http.Error(w, "agent service not connected", http.StatusServiceUnavailable)
			return
		}
		body, _ := json.Marshal(req)
		if err := c.Call(ipc.Message{Type: ipc.TypeActivityNoticeAck, ID: "notice-ack", Body: body}); err != nil {
			http.Error(w, "agent service not reachable", http.StatusBadGateway)
			return
		}
		_ = c.GetHealth() // the menu line and the next decision follow the service's answer
	}
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func openDashboardWindow(hash string) {
	if dashboardPort == 0 {
		return
	}
	url := fmt.Sprintf("http://127.0.0.1:%d/%s", dashboardPort, hash)
	candidates := []string{
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Google\Chrome\Application\chrome.exe`,
		`C:\Program Files (x86)\Google\Chrome\Application\chrome.exe`,
	}
	for _, bin := range candidates {
		if _, err := os.Stat(bin); err == nil {
			_ = hiddenexec.Command(bin, "--app="+url, "--window-size=980,720").Start()
			return
		}
	}
	_ = openURL(url)
}
