//go:build windows && labetw

package activity

// W7 lab-only ETW tests, WN-T01..T10 (design reports/w7-endpoint-activity-plan.md §6.2). They run
// the real trace session, the real enrichment and real program starts, as SYSTEM on the Windows
// lab PC only, with a person signed in on the console. They never run on a build host or in CI
// (build tag labetw). Build and run commands are in reports/w7-as-integration.md.
//
// Inputs the operator gives (a check that cannot verify fails; nothing is skipped):
//   LABETW_USB_EXE   an exe on a removable drive, at most 64 MiB (WN-T05)
//   LABETW_FWLOG     the Windows Firewall log with allowed connections logged (WN-T08)
//
// Every start goes through CreateProcessAsUser with the console person's token from this SYSTEM
// process, so the event's SID is the creator's (S-1-5-18): each start takes the elevated-start
// path (AS-5 §7, the token user read in the worker). WN-T02 adds a start with the person's linked
// (elevated) token. A start the person makes by hand is lab row AS-L02, not here.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const labWait = 30 * time.Second

// labPerson is the person signed in on the console: session, SID and logon token.
type labPerson struct {
	session uint32
	sid     string
	token   windows.Token
}

func consolePerson(t *testing.T) labPerson {
	t.Helper()
	s := windows.WTSGetActiveConsoleSessionId()
	if s == 0 || s == 0xFFFFFFFF {
		t.Fatal("no console session: sign a test person in on the lab PC first")
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(s, &tok); err != nil {
		t.Fatalf("WTSQueryUserToken(%d): %v (run as SYSTEM, with a person signed in)", s, err)
	}
	t.Cleanup(func() { _ = tok.Close() })
	tu, err := tok.GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	sid := tu.User.Sid.String()
	if serviceSID(sid) {
		t.Fatalf("console session %d belongs to %s, not a person", s, sid)
	}
	return labPerson{session: s, sid: sid, token: tok}
}

// labRun is a started real source and what it handed over.
type labRun struct {
	t    *testing.T
	src  Source
	lost atomic.Int64

	mu   sync.Mutex
	rows []Raw
	hold chan struct{} // when set, the sink waits on it (WN-T10)
}

func startLab(t *testing.T, p labPerson) *labRun {
	t.Helper()
	g := &labRun{t: t}
	src, err := NewProgramStartSource(ProgramStartOptions{
		Lost:    func(n int64) { g.lost.Add(n) },
		Wants:   func(id int, sid string) bool { return id == int(p.session) && strings.EqualFold(sid, p.sid) },
		Session: func(id int) bool { return id == int(p.session) },
	})
	if err != nil {
		t.Fatal(err)
	}
	g.src = src
	if err := src.Start(g.sink); err != nil {
		t.Fatalf("start: %v", err)
	}
	t.Cleanup(func() { _ = src.Stop() })
	return g
}

func (g *labRun) sink(r Raw) {
	g.mu.Lock()
	hold := g.hold
	g.mu.Unlock()
	if hold != nil {
		<-hold
	}
	g.mu.Lock()
	g.rows = append(g.rows, r)
	g.mu.Unlock()
}

// waitFor returns the first row whose program path ends with name (case-insensitive).
func (g *labRun) waitFor(name string) Raw {
	g.t.Helper()
	deadline := time.Now().Add(labWait)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		for _, r := range g.rows {
			if r.Program != nil && strings.HasSuffix(strings.ToLower(r.Program.Path), strings.ToLower(name)) {
				g.mu.Unlock()
				return r
			}
		}
		g.mu.Unlock()
		time.Sleep(200 * time.Millisecond)
	}
	g.t.Fatalf("no program-start row for %s within %s (lost=%d)", name, labWait, g.lost.Load())
	return Raw{}
}

// startAs starts cmdline in the person's session with tok and returns its process handle.
func startAs(t *testing.T, tok windows.Token, cmdline string) windows.Handle {
	t.Helper()
	cl, err := windows.UTF16PtrFromString(cmdline)
	if err != nil {
		t.Fatal(err)
	}
	desk, _ := windows.UTF16PtrFromString(`winsta0\default`)
	si := windows.StartupInfo{Cb: uint32(unsafe.Sizeof(windows.StartupInfo{})), Desktop: desk}
	var pi windows.ProcessInformation
	if err := windows.CreateProcessAsUser(tok, nil, cl, nil, nil, false, windows.CREATE_NO_WINDOW, nil, nil, &si, &pi); err != nil {
		t.Fatalf("CreateProcessAsUser %q: %v", cmdline, err)
	}
	_ = windows.CloseHandle(pi.Thread)
	t.Cleanup(func() {
		_ = windows.TerminateProcess(pi.Process, 0)
		_ = windows.CloseHandle(pi.Process)
	})
	return pi.Process
}

func system32(name string) string {
	return filepath.Join(os.Getenv("SystemRoot"), "System32", name)
}

// labDir is a scratch folder for copies, removed after the test.
func labDir(t *testing.T) string {
	t.Helper()
	d := filepath.Join(os.Getenv("ProgramData"), "AmastanLabETW")
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func copyFile(t *testing.T, from, to string, pad int64) {
	t.Helper()
	in, err := os.Open(from)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(to)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if pad > 0 { // an overlay after the image: the program still starts
		if _, err := io.Copy(out, io.LimitReader(labZeros{}, pad)); err != nil {
			t.Fatal(err)
		}
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

type labZeros struct{}

func (labZeros) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func fileSHA256(t *testing.T, path string) string {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(h.Sum(nil))
}

// logmanQuery runs logman query <args> -ets.
func logmanQuery(args ...string) (string, error) {
	out, err := exec.Command("logman", append(append([]string{"query"}, args...), "-ets")...).CombinedOutput()
	return string(out), err
}

// sessionGone: the system has no session of our name (EVENT_TRACE_CONTROL_QUERY says not found).
func sessionGone() bool {
	err := winTrace{}.controlSession(0, SessionName, controlProps(), controlQuery)
	return errors.Is(err, errSessionNotFound)
}

// WN-T01: the session Amastan-Activity starts, enables only the process keyword of
// Microsoft-Windows-Kernel-Process, and logman lists it.
func TestWNT01SessionStartsWithTheProcessKeywordOnly(t *testing.T) {
	startLab(t, consolePerson(t))
	all, err := logmanQuery()
	if err != nil || !strings.Contains(all, SessionName) {
		t.Fatalf("logman query -ets does not list %s (err %v):\n%s", SessionName, err, all)
	}
	one, err := logmanQuery(SessionName)
	if err != nil {
		t.Fatalf("logman query %s -ets: %v\n%s", SessionName, err, one)
	}
	up := strings.ToUpper(one)
	guids := map[string]bool{}
	for _, m := range regexp.MustCompile(`\{[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}\}`).FindAllString(up, -1) {
		guids[m] = true
	}
	if !guids["{22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}"] || len(guids) != 1 {
		t.Fatalf("the session must enable Microsoft-Windows-Kernel-Process and no other provider (GUIDs %v):\n%s", guids, one)
	}
	// Keywords: 0x10 (process) is listed; 0x20 (thread), 0x40 (image load) or any wider mask is not.
	keys := regexp.MustCompile(`0X([0-9A-F]+)`).FindAllStringSubmatch(up, -1)
	process := false
	for _, k := range keys {
		v := strings.TrimLeft(k[1], "0")
		process = process || v == "10"
		if v == "20" || v == "40" || v == "30" || v == "50" || v == "60" || v == "70" {
			t.Fatalf("a thread or image-load keyword is listed (0x%s):\n%s", k[1], one)
		}
	}
	if !process {
		t.Fatalf("the process keyword 0x10 is not listed:\n%s", one)
	}
}

// WN-T02: a program started in the person's session gives one event with the person's SID, the
// session and a DOS path; so does a start with the person's elevated (linked) token. Nothing lost.
func TestWNT02AStartInThePersonsSessionNamesThePerson(t *testing.T) {
	p := consolePerson(t)
	g := startLab(t, p)
	notepad := system32("notepad.exe")
	startAs(t, p.token, `"`+notepad+`"`)
	r := g.waitFor(`\notepad.exe`)
	if !strings.EqualFold(r.UserSID, p.sid) || r.SessionID != int(p.session) || r.Kind != KindProgramStart {
		t.Fatalf("row %+v: want SID %s session %d", r, p.sid, p.session)
	}
	if strings.HasPrefix(r.Program.Path, `\Device\`) || strings.HasPrefix(r.Program.Path, `\\?\`) || len(r.Program.Path) < 3 || r.Program.Path[1] != ':' {
		t.Fatalf("path %q is not a DOS path", r.Program.Path)
	}
	if r.At.IsZero() || time.Since(r.At) > time.Minute || time.Until(r.At) > time.Minute {
		t.Fatalf("create time %v is not now", r.At)
	}

	elevated, err := p.token.GetLinkedToken()
	if err != nil {
		t.Fatalf("the test person has no linked (elevated) token: sign in an administrator with UAC on: %v", err)
	}
	defer elevated.Close()
	startAs(t, elevated, `"`+system32("whoami.exe")+`" /all`)
	e := g.waitFor(`\whoami.exe`)
	if !strings.EqualFold(e.UserSID, p.sid) || e.SessionID != int(p.session) {
		t.Fatalf("elevated start row %+v: want the person's SID %s, never S-1-5-18", e, p.sid)
	}
	if n := g.lost.Load(); n != 0 {
		t.Fatalf("etw_lost %d: a start was lost (CreateTime differs from GetProcessTimes?)", n)
	}
}

// WN-T03: a stale session with the same name (a crashed service) is stopped at start.
func TestWNT03AStaleSessionIsStoppedAtStart(t *testing.T) {
	p := consolePerson(t)
	h, err := winTrace{}.startSession(SessionName, startProps())
	if err != nil && !errors.Is(err, errSessionExists) {
		t.Fatalf("make a stale session: %v", err)
	}
	_ = h
	g := startLab(t, p)
	if !g.src.Running() {
		t.Fatal("the source does not run after stopping the stale session")
	}
	startAs(t, p.token, `"`+system32("hostname.exe")+`"`)
	g.waitFor(`\hostname.exe`) // the new session delivers: the stale one is gone
}

// WN-T04: Stop removes the session; nothing is left on the PC (no session, no .etl file).
func TestWNT04StopLeavesNothing(t *testing.T) {
	g := startLab(t, consolePerson(t))
	if sessionGone() {
		t.Fatal("no session while the source runs")
	}
	if err := g.src.Stop(); err != nil {
		t.Fatal(err)
	}
	if !sessionGone() || g.src.Running() {
		t.Fatalf("after Stop: session gone=%v running=%v", sessionGone(), g.src.Running())
	}
	if out, err := logmanQuery(SessionName); err == nil {
		t.Fatalf("logman still lists %s after Stop:\n%s", SessionName, out)
	}
	for _, dir := range []string{filepath.Join(os.Getenv("SystemRoot"), "System32", "LogFiles", "WMI"), os.TempDir(), os.Getenv("ProgramData")} {
		hits, _ := filepath.Glob(filepath.Join(dir, SessionName+"*.etl"))
		if len(hits) != 0 {
			t.Fatalf("trace files left: %v", hits)
		}
	}
}

// WN-T05: an exe on a USB drive: from_removable, hashed under the 64 MiB cap.
func TestWNT05AnExeOnAUSBDrive(t *testing.T) {
	exe := os.Getenv("LABETW_USB_EXE")
	if exe == "" {
		t.Fatal("LABETW_USB_EXE is not set: put an exe (at most 64 MiB) on a removable drive and name it")
	}
	st, err := os.Stat(exe)
	if err != nil {
		t.Fatalf("LABETW_USB_EXE %q: %v", exe, err)
	}
	if st.Size() > hashCapRemovable {
		t.Fatalf("LABETW_USB_EXE %q is %d bytes: at most 64 MiB", exe, st.Size())
	}
	p := consolePerson(t)
	g := startLab(t, p)
	startAs(t, p.token, `"`+exe+`"`)
	r := g.waitFor(`\` + filepath.Base(exe))
	if !r.Program.FromRemovable || r.Program.HashStatus != "ok" || r.Program.SHA256 != fileSHA256(t, exe) {
		t.Fatalf("USB exe: removable=%v hash_status=%q sha256=%q", r.Program.FromRemovable, r.Program.HashStatus, r.Program.SHA256)
	}
}

// WN-T06: a renamed copy of a signed tool keeps both names: the new file name and the version
// resource's original name.
func TestWNT06ARenamedSignedToolKeepsBothNames(t *testing.T) {
	p := consolePerson(t)
	copyTo := filepath.Join(labDir(t), "renamed-tool.exe")
	copyFile(t, system32("whoami.exe"), copyTo, 0)
	g := startLab(t, p)
	startAs(t, p.token, `"`+copyTo+`"`)
	r := g.waitFor(`\renamed-tool.exe`)
	if !strings.EqualFold(r.Program.Name, "renamed-tool.exe") || !strings.EqualFold(r.Program.OriginalName, "whoami.exe") {
		t.Fatalf("names: %q / original %q", r.Program.Name, r.Program.OriginalName)
	}
	if r.Program.Signature != "catalog" && r.Program.Signature != "embedded" {
		t.Fatalf("a copy of a signed tool reads %q", r.Program.Signature)
	}
}

// WN-T07: an unsigned exe (this test binary, copied) reads unsigned.
func TestWNT07AnUnsignedExeReadsUnsigned(t *testing.T) {
	p := consolePerson(t)
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	copyTo := filepath.Join(labDir(t), "unsigned-test.exe")
	copyFile(t, self, copyTo, 0)
	g := startLab(t, p)
	startAs(t, p.token, `"`+copyTo+`" -test.run=^$`)
	r := g.waitFor(`\unsigned-test.exe`)
	if r.Program.Signature != "unsigned" || r.Program.Publisher != "" {
		t.Fatalf("unsigned exe reads %q, publisher %q", r.Program.Signature, r.Program.Publisher)
	}
}

// WN-T08: a System32 binary reads catalog, and the check makes no network request: no new
// firewall-log line to port 80 (CRL, OCSP and AIA fetches are plain HTTP) while it runs.
func TestWNT08ASystem32BinaryReadsCatalogWithNoNetwork(t *testing.T) {
	fw := os.Getenv("LABETW_FWLOG")
	if fw == "" {
		t.Fatal("LABETW_FWLOG is not set: turn on firewall logging of allowed connections and name the log")
	}
	before, err := os.ReadFile(fw)
	if err != nil {
		t.Fatalf("firewall log %q: %v", fw, err)
	}
	p := consolePerson(t)
	g := startLab(t, p)
	startAs(t, p.token, `"`+system32("hostname.exe")+`"`)
	r := g.waitFor(`\hostname.exe`)
	if r.Program.Signature != "catalog" || r.Program.Publisher == "" {
		t.Fatalf("System32 binary reads %q, publisher %q", r.Program.Signature, r.Program.Publisher)
	}
	time.Sleep(5 * time.Second) // the firewall log is written with a delay
	after, err := os.ReadFile(fw)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) < len(before) {
		t.Fatal("the firewall log was rotated during the test: run it again")
	}
	for _, line := range strings.Split(string(after[len(before):]), "\n") {
		f := strings.Fields(line)
		if len(f) > 7 && f[2] == "ALLOW" && f[7] == "80" {
			t.Fatalf("a port-80 request during the signature check: %s", line)
		}
	}
}

// WN-T09: a 300 MiB exe reads too_large and its bytes are never read.
func TestWNT09ATooLargeExeIsNeverRead(t *testing.T) {
	p := consolePerson(t)
	big := filepath.Join(labDir(t), "big-tool.exe")
	copyFile(t, system32("hostname.exe"), big, 300<<20)
	g := startLab(t, p)
	readBefore := processReadBytes(t)
	startAs(t, p.token, `"`+big+`"`)
	r := g.waitFor(`\big-tool.exe`)
	read := processReadBytes(t) - readBefore
	if r.Program.HashStatus != "too_large" || r.Program.SHA256 != "" || r.Program.Signature != "" || r.Program.OriginalName != "" {
		t.Fatalf("300 MiB exe: %+v", *r.Program)
	}
	if read > 16<<20 {
		t.Fatalf("this process read %d bytes while the 300 MiB exe was handled: the file was read", read)
	}
}

// processReadBytes is this process's I/O read count (GetProcessIoCounters).
func processReadBytes(t *testing.T) uint64 {
	t.Helper()
	var c windows.IO_COUNTERS
	proc := windows.NewLazySystemDLL("kernel32.dll").NewProc("GetProcessIoCounters")
	if r, _, err := proc.Call(uintptr(windows.CurrentProcess()), uintptr(unsafe.Pointer(&c))); r == 0 {
		t.Fatalf("GetProcessIoCounters: %v", err)
	}
	return c.ReadTransferCount
}

// WN-T10: a forced overrun (the worker held while 600 programs start; the ring holds 512) gives
// etw_lost > 0, reported through Lost.
func TestWNT10AForcedOverrunIsCountedLost(t *testing.T) {
	p := consolePerson(t)
	g := startLab(t, p)
	hold := make(chan struct{})
	g.mu.Lock()
	g.hold = hold
	g.mu.Unlock()
	cmd := system32("cmd.exe")
	for i := 0; i < 600; i++ {
		h := startAs(t, p.token, fmt.Sprintf(`"%s" /c exit %d`, cmd, i%2))
		_, _ = windows.WaitForSingleObject(h, 5000)
	}
	close(hold)
	deadline := time.Now().Add(lostQueryEvery + labWait)
	for time.Now().Before(deadline) && g.lost.Load() == 0 {
		time.Sleep(time.Second)
	}
	if n := g.lost.Load(); n <= 0 {
		t.Fatalf("etw_lost %d after 600 starts with the worker held", n)
	}
}
