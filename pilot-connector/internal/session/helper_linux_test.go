//go:build linux

package session

import (
	"context"
	"encoding/json"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ca"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W7-LINUX L4 (parity rows 12 and 15). On Windows the tray (a user process) talks to the
// LocalSystem service over the named pipe: it shows the status, the DLP justify form (2-minute
// fallback), and the service opens RBI in the console user's session. On Linux there was nothing
// in the session: no helper, the Chrome-family NSS order of the trust area (L3) had nobody to run
// it, and RBI open failed by design (P1a). These tests drive the helper against a real socket
// server and a faked desktop.

func TestHelperRefusesToRunAsRoot(t *testing.T) {
	sys := newFakeSys()
	sys.euid = 0
	dialed := false
	h := &Helper{Sys: sys, Dial: func(context.Context) (Conn, error) { dialed = true; return nil, context.Canceled }}
	if err := h.Run(context.Background()); err != ErrRoot {
		t.Fatalf("Run as root = %v, want ErrRoot", err)
	}
	if code := h.Enrol(context.Background(), &strings.Builder{}); code == 0 {
		t.Fatal("the enrolment window must not run as root")
	}
	if dialed || len(sys.all()) != 0 {
		t.Fatalf("a root helper did something: dialed=%v runs=%v", dialed, sys.all())
	}
}

func TestHelperTakesOrdersOnlyFromARootService(t *testing.T) {
	s := newTestService(t) // served by this test's uid, not root
	s.nssOrder = `{"trust":[{"sha256":"` + strings.Repeat("a", 64) + `"}]}`
	sys := newFakeSys()
	applied := 0
	_, logs := startHelper(t, s, sys, func(h *Helper) {
		h.ServerUID = 0
		h.ApplyNSS = func(context.Context, string, ca.NSSOrder) ca.NSSReport { applied++; return ca.NSSReport{} }
	})
	time.Sleep(300 * time.Millisecond)
	s.srv.Broadcast(ipc.Message{Type: ipc.TypeRBIOpen, Body: []byte(`{"id":"x","url":"https://kasm.example/"}`)})
	time.Sleep(200 * time.Millisecond)
	if n := len(s.messages(ipc.TypeSessionHello)) + len(s.messages(ipc.TypeTrustNSSGet)); n != 0 {
		t.Fatalf("the helper talked to a non-root server (%d messages)", n)
	}
	if applied != 0 || len(sys.ran(xdgOpenTool)) != 0 {
		t.Fatalf("an order from a non-root server was carried out: nss=%d xdg-open=%v", applied, sys.ran(xdgOpenTool))
	}
	_ = logs
}

func TestHelperSaysHelloWithAnHonestStatusAndNeverClaimsATray(t *testing.T) {
	for _, tc := range []struct {
		name   string
		setup  func(*fakeSys)
		want   []string
		reason string
	}{
		{"stock GNOME, no tray host", func(*fakeSys) {}, []string{CodeTrayNoHost}, TrayNoHost},
		{"tray host present", func(f *fakeSys) {
			f.script(gdbusTool, func(context.Context, Cmd) (Result, error) { return Result{Stdout: []byte("(true,)\n")}, nil })
		}, []string{CodeTrayNotBuilt}, TrayNotBuilt},
		{"no gdbus: cannot check, no tray", func(f *fakeSys) { delete(f.have, gdbusTool) }, []string{CodeTrayNoHost}, TrayNoHost},
		{"no display, no zenity, no notify-send", func(f *fakeSys) {
			f.env = map[string]string{}
			delete(f.have, zenityTool)
			delete(f.have, notifyTool)
		}, []string{CodeNoDialog, CodeNoGraphicalSession, CodeNoNotifications, CodeTrayNoHost}, TrayNoHost},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newTestService(t)
			sys := newFakeSys()
			tc.setup(sys)
			startHelper(t, s, sys, nil)
			waitFor(t, "hello", func() bool { return len(s.messages(ipc.TypeSessionHello)) > 0 })
			var hello ipc.SessionHello
			if err := json.Unmarshal(s.messages(ipc.TypeSessionHello)[0].Body, &hello); err != nil {
				t.Fatal(err)
			}
			if hello.Status != StatusWindow || hello.TrayReason != tc.reason {
				t.Errorf("status=%q tray=%q, want %q / %q (this build draws no tray icon)", hello.Status, hello.TrayReason, StatusWindow, tc.reason)
			}
			if strings.Join(hello.Codes, ",") != strings.Join(tc.want, ",") {
				t.Errorf("codes %v, want %v", hello.Codes, tc.want)
			}
			for _, c := range hello.Codes {
				if !strings.HasPrefix(c, "session:unsupported_") {
					t.Errorf("code %q is not a session:unsupported_<reason> code", c)
				}
			}
			for _, c := range sys.ran(gdbusTool) {
				if strings.Join(c.Args, " ") != "call --session --dest org.freedesktop.DBus --object-path /org/freedesktop/DBus --method org.freedesktop.DBus.NameHasOwner org.kde.StatusNotifierWatcher" {
					t.Errorf("gdbus %v", c.Args)
				}
			}
		})
	}
}

func TestHelperRunsTheNSSOrderOnTheUsersOwnHomeAndReportsIt(t *testing.T) {
	s := newTestService(t)
	sum := strings.Repeat("b", 64)
	s.nssOrder = `{"trust":[{"sha256":"` + sum + `","nickname":"amastan-ca-bbbb","pem":"x"}]}`
	sys := newFakeSys()
	var gotHome string
	var gotOrder ca.NSSOrder
	startHelper(t, s, sys, func(h *Helper) {
		h.ApplyNSS = func(_ context.Context, home string, o ca.NSSOrder) ca.NSSReport {
			gotHome, gotOrder = home, o
			return ca.NSSReport{CheckedAt: "now", Databases: []ca.NSSDatabase{{Browser: "chrome", Path: home + "/.pki/nssdb", Install: true, Trusted: []string{sum}}}}
		}
	})
	waitFor(t, "NSS report", func() bool { return len(s.messages(ipc.TypeTrustNSSReport)) > 0 })
	if gotHome != "/home/alice" || len(gotOrder.Trust) != 1 || gotOrder.Trust[0].SHA256 != sum {
		t.Fatalf("ApplyNSS(home=%q, order=%+v)", gotHome, gotOrder)
	}
	var rep ca.NSSReport
	if err := json.Unmarshal(s.messages(ipc.TypeTrustNSSReport)[0].Body, &rep); err != nil || len(rep.Databases) != 1 || rep.Databases[0].Trusted[0] != sum {
		t.Fatalf("report %+v (%v)", rep, err)
	}
	peer, _ := s.peerOf(ipc.TypeTrustNSSReport)
	if peer.UID != uint32(os.Getuid()) {
		t.Errorf("the report came from uid %d; the service files it under the kernel's uid", peer.UID)
	}
}

// justifyRig: a helper connected, and a justify request broadcast by the service.
func justifyRig(t *testing.T, sys *fakeSys) *testService {
	t.Helper()
	s := newTestService(t)
	startHelper(t, s, sys, nil)
	waitFor(t, "hello", func() bool { return len(s.messages(ipc.TypeSessionHello)) > 0 })
	body, _ := json.Marshal(ipc.JustifyReq{CorrelationID: "corr-1", PolicyAction: "justify", Message: "Sensitive transfer requires business justification"})
	s.srv.Broadcast(ipc.Message{Type: ipc.TypeDLPJustifyReq, Body: body})
	return s
}

func justifyAnswers(t *testing.T, s *testService) []ipc.JustifyResp {
	var out []ipc.JustifyResp
	for _, m := range s.messages(ipc.TypeDLPJustifyResp) {
		var r ipc.JustifyResp
		if err := json.Unmarshal(m.Body, &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestJustifySubmitSendsTheTypedReason(t *testing.T) {
	sys := newFakeSys()
	calls := 0
	sys.script(zenityTool, func(context.Context, Cmd) (Result, error) {
		calls++
		if calls == 1 {
			return Result{Stdout: []byte("\n")}, nil // Submit with nothing typed
		}
		return Result{Stdout: []byte("Quarterly report for the auditor\n")}, nil
	})
	s := justifyRig(t, sys)
	waitFor(t, "justify answer", func() bool { return len(s.messages(ipc.TypeDLPJustifyResp)) > 0 })
	got := justifyAnswers(t, s)
	want := ipc.JustifyResp{CorrelationID: "corr-1", Approved: true, Justification: "Quarterly report for the auditor", Method: JustifyMethodDialog}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("answers %+v, want [%+v]", got, want)
	}
	runs := sys.ran(zenityTool)
	if len(runs) != 2 {
		t.Fatalf("an empty reason asks again (Windows: \"Enter a justification, or deny.\"): %d dialogs", len(runs))
	}
	if !strings.Contains(argWith(runs[1], "--text="), "Enter a justification, or deny.") {
		t.Errorf("second dialog text %q", argWith(runs[1], "--text="))
	}
	first := runs[0]
	// Round 3 (session review P3): "--no-markup", the service's message is shown as plain text.
	for _, want := range []string{"--entry", "--no-markup", "--ok-label=Submit", "--extra-button=Deny", "--cancel-label=Close", "--title=Business justification"} {
		if argWith(first, want) == "" && !contains(first.Args, want) {
			t.Errorf("justify dialog args %v lack %s", first.Args, want)
		}
	}
	if to, err := strconv.Atoi(argWith(first, "--timeout=")); err != nil || to < 1 || to > 120 {
		t.Errorf("--timeout=%d (%v): the dialog closes by the service's two minutes", to, err)
	}
	if !strings.Contains(argWith(first, "--text="), "Sensitive transfer requires business justification") {
		t.Errorf("the service's message is shown: %q", argWith(first, "--text="))
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestJustifyDenyIsAPersonsAnswer(t *testing.T) {
	sys := newFakeSys()
	sys.script(zenityTool, func(context.Context, Cmd) (Result, error) { return Result{Stdout: []byte("Deny\n"), Exit: 1}, nil })
	s := justifyRig(t, sys)
	waitFor(t, "justify answer", func() bool { return len(s.messages(ipc.TypeDLPJustifyResp)) > 0 })
	want := ipc.JustifyResp{CorrelationID: "corr-1", Approved: false, Method: JustifyMethodDialog}
	if got := justifyAnswers(t, s); len(got) != 1 || got[0] != want {
		t.Fatalf("answers %+v, want [%+v]", got, want)
	}
}

func TestJustifyClosedOrTimedOutLeavesTheServicesTwoMinuteFallback(t *testing.T) {
	for name, script := range map[string]func(context.Context, Cmd) (Result, error){
		"closed":          func(context.Context, Cmd) (Result, error) { return Result{Exit: 1}, nil },
		"zenity timeout":  func(context.Context, Cmd) (Result, error) { return Result{Exit: 5}, nil },
		"still open at 2": func(ctx context.Context, _ Cmd) (Result, error) { <-ctx.Done(); return Result{}, ctx.Err() },
	} {
		t.Run(name, func(t *testing.T) {
			sys := newFakeSys()
			sys.script(zenityTool, script)
			s := justifyRig(t, sys)
			waitFor(t, "the dialog", func() bool { return len(sys.ran(zenityTool)) > 0 })
			time.Sleep(2500 * time.Millisecond) // JustifyWait is 2 s in these tests
			if got := justifyAnswers(t, s); len(got) != 0 {
				t.Fatalf("no answer was given, so none is sent (the service answers auto_unattended at 2 min): %+v", got)
			}
		})
	}
}

func TestJustifyWithoutADialogAnswersUnattendedAtOnceAndSaysSo(t *testing.T) {
	sys := newFakeSys()
	delete(sys.have, zenityTool)
	s := justifyRig(t, sys)
	waitFor(t, "justify answer", func() bool { return len(s.messages(ipc.TypeDLPJustifyResp)) > 0 })
	if got := justifyAnswers(t, s); len(got) != 1 || got[0] != ipc.UnattendedJustify("corr-1") {
		t.Fatalf("answers %+v, want auto_unattended (Windows: no dashboard)", got)
	}
	var body []string
	waitFor(t, "the notification that says why", func() bool {
		for _, c := range sys.ran(notifyTool) {
			if strings.Contains(strings.Join(c.Args, " "), "zenity is not installed") {
				body = c.Args
				return true
			}
		}
		return false
	})
	if strings.Contains(strings.ToLower(strings.Join(body, " ")), "block") || strings.Contains(strings.ToLower(strings.Join(body, " ")), "prevent") {
		t.Errorf("DLP is detect-and-alert: no prevention claim in %v", body)
	}
}

func TestRBIOpenRunsXdgOpenAsTheUserAndReportsTheResult(t *testing.T) {
	s := newTestService(t)
	sys := newFakeSys()
	sys.script(xdgOpenTool, func(_ context.Context, c Cmd) (Result, error) {
		if strings.Contains(c.Args[0], "fail") {
			return Result{Exit: 4, Stderr: []byte("no method available for opening")}, nil
		}
		return Result{}, nil
	})
	startHelper(t, s, sys, nil)
	waitFor(t, "hello", func() bool { return len(s.messages(ipc.TypeSessionHello)) > 0 })
	open := func(id, url string) {
		body, _ := json.Marshal(ipc.RBIOpen{ID: id, URL: url})
		s.srv.SendToUID(uint32(os.Getuid()), ipc.Message{Type: ipc.TypeRBIOpen, ID: id, Body: body})
	}
	open("ok", "https://kasm.example.test/#/session/1")
	open("bad", "https://fail.example.test/")
	open("file", "file:///etc/shadow")
	open("opt", "--help")
	waitFor(t, "4 results", func() bool { return len(s.messages(ipc.TypeRBIOpenResult)) == 4 })
	res := map[string]ipc.RBIOpenResult{}
	for _, m := range s.messages(ipc.TypeRBIOpenResult) {
		var r ipc.RBIOpenResult
		_ = json.Unmarshal(m.Body, &r)
		res[r.ID] = r
	}
	if !res["ok"].OK || res["bad"].OK || !strings.Contains(res["bad"].Error, "exited 4") {
		t.Errorf("results %+v", res)
	}
	if res["file"].OK || res["opt"].OK {
		t.Errorf("only http(s) URLs are opened: %+v", res)
	}
	runs := sys.ran(xdgOpenTool)
	if len(runs) != 2 || len(runs[0].Args) != 1 || runs[0].Path != "/usr/bin/xdg-open" {
		t.Fatalf("xdg-open runs %+v: one argument, the URL, never a refused one", runs)
	}
	if sys.euid == 0 {
		t.Fatal("test bug: the helper ran as root")
	}
}

func TestRBIOpenWithoutADisplayIsAnErrorNotAnOpen(t *testing.T) {
	s := newTestService(t)
	sys := newFakeSys()
	sys.env = map[string]string{}
	startHelper(t, s, sys, nil)
	waitFor(t, "hello", func() bool { return len(s.messages(ipc.TypeSessionHello)) > 0 })
	body, _ := json.Marshal(ipc.RBIOpen{ID: "x", URL: "https://kasm.example.test/"})
	s.srv.SendToUID(uint32(os.Getuid()), ipc.Message{Type: ipc.TypeRBIOpen, Body: body})
	waitFor(t, "result", func() bool { return len(s.messages(ipc.TypeRBIOpenResult)) == 1 })
	var r ipc.RBIOpenResult
	_ = json.Unmarshal(s.messages(ipc.TypeRBIOpenResult)[0].Body, &r)
	if r.OK || len(sys.ran(xdgOpenTool)) != 0 {
		t.Fatalf("result %+v, runs %v", r, sys.ran(xdgOpenTool))
	}
}

func TestProxyIntentIsKeptNeverAppliedAndSettingsAreNeverRead(t *testing.T) {
	s := newTestService(t)
	sys := newFakeSys()
	h, _ := startHelper(t, s, sys, nil)
	waitFor(t, "hello", func() bool { return len(s.messages(ipc.TypeSessionHello)) > 0 })
	before := len(sys.all())
	body, _ := json.Marshal(ipc.ProxyApplyBody{ProxyMode: "direct", DirectGateway: "203.0.113.5:80", Bypass: "<local>"})
	s.srv.Broadcast(ipc.Message{Type: ipc.TypeProxyApplyUser, Body: body})
	waitFor(t, "the intent", func() bool { return h.ProxyIntent() != nil })
	if p := h.ProxyIntent(); p.ProxyMode != "direct" || p.DirectGateway != "203.0.113.5:80" {
		t.Fatalf("intent %+v", p)
	}
	time.Sleep(100 * time.Millisecond)
	if extra := sys.all()[before:]; len(extra) != 0 {
		t.Fatalf("the payload is informational on Linux (the network area applies the proxy): ran %+v", extra)
	}
	for _, k := range sys.envAsk {
		if strings.Contains(strings.ToLower(k), "proxy") {
			t.Errorf("the helper read %s: the proxy comes from the payload only", k)
		}
	}
}

func TestHealthNotifiesOnChangesAndOnceWhenNotEnrolled(t *testing.T) {
	sys := newFakeSys()
	h := &Helper{Sys: sys, Lang: LangFR}
	h.env = Detect(context.Background(), sys)
	ctx := context.Background()
	h.onHealth(ctx, ipc.HealthBody{DeviceID: ""})
	h.onHealth(ctx, ipc.HealthBody{DeviceID: ""})
	h.onHealth(ctx, ipc.HealthBody{DeviceID: "d", Overall: "ok"})
	h.onHealth(ctx, ipc.HealthBody{DeviceID: "d", Overall: "ok"})
	h.onHealth(ctx, ipc.HealthBody{DeviceID: "d", Overall: "degraded"})
	n := sys.ran(notifyTool)
	if len(n) != 3 {
		t.Fatalf("notifications %d, want 3 (not enrolled once, ok, degraded): %+v", len(n), n)
	}
	if !strings.Contains(n[0].Args[len(n[0].Args)-1], "pas encore inscrit") || !strings.Contains(n[2].Args[len(n[2].Args)-1], "degraded") {
		t.Errorf("notification bodies %q / %q", n[0].Args, n[2].Args)
	}
	if len(sys.ran(zenityTool)) != 0 {
		t.Error("the enrolment window opens on its own only when asked (AutoEnrol)")
	}
}

func TestStatusWindowShowsTheServiceAnswerAndWhyThereIsNoTray(t *testing.T) {
	s := newTestService(t)
	sys := newFakeSys()
	h := &Helper{Sys: sys, Dial: DialSocket(s.path), ServerUID: uint32(os.Geteuid()), Lang: LangEN}
	var out strings.Builder
	if code := h.ShowStatus(context.Background(), &out); code != 0 {
		t.Fatalf("exit %d", code)
	}
	runs := sys.ran(zenityTool)
	if len(runs) != 1 || !contains(runs[0].Args, "--text-info") {
		t.Fatalf("status window %+v", runs)
	}
	text := string(runs[0].Stdin)
	for _, want := range []string{"Service: running (ok)", "Enrolled: yes, device dev-1", "Desktop session: wayland", "No tray icon: this desktop has no StatusNotifierItem/AppIndicator area"} {
		if !strings.Contains(text, want) {
			t.Errorf("status text lacks %q:\n%s", want, text)
		}
	}

	// No zenity, service down: printed, and it says the service is not reachable.
	sys2 := newFakeSys()
	delete(sys2.have, zenityTool)
	h2 := &Helper{Sys: sys2, Dial: DialSocket(s.path + ".none"), ServerUID: 0, Lang: LangEN}
	out.Reset()
	h2.ShowStatus(context.Background(), &out)
	if !strings.Contains(out.String(), "Service: not reachable") || len(sys2.ran(zenityTool)) != 0 {
		t.Fatalf("printed status:\n%s", out.String())
	}
}

func TestSessionLockAllowsOneHelperPerUser(t *testing.T) {
	dir := t.TempDir()
	release, ok, err := lockSession(dir)
	if err != nil || !ok {
		t.Fatalf("first lock: %v %v", ok, err)
	}
	if _, ok2, err := lockSession(dir); err != nil || ok2 {
		t.Fatalf("second helper of the same user must stand down: ok=%v err=%v", ok2, err)
	}
	release()
	if r, ok3, _ := lockSession(dir); !ok3 {
		t.Fatal("lock not released")
	} else {
		r()
	}
	if _, _, err := lockSession(""); err == nil {
		t.Fatal("no XDG_RUNTIME_DIR: not a desktop session")
	}
}

func TestMainUsage(t *testing.T) {
	var out, errb strings.Builder
	if code := Main([]string{"--help"}, &out, &errb); code != 0 || !strings.Contains(out.String(), "--enrol") {
		t.Fatalf("help exit %d:\n%s", code, out.String())
	}
	if code := Main([]string{"--frobnicate"}, &out, &errb); code != 2 {
		t.Fatalf("unknown option exit %d", code)
	}
	if code := Main([]string{"--status", "--enrol"}, &out, &errb); code != 2 {
		t.Fatalf("two modes exit %d", code)
	}
}
