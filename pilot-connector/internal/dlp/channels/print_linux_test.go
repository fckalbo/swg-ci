//go:build linux

package channels

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
)

// W7-LINUX L5 item 2: printing through the local cupsd (fake cupsd: an IPP server on a Unix
// socket). Same event as Windows; what cannot be seen says so.

type fakeJob struct {
	id                  int
	name, user, printer string
	nameWithLanguage    bool
}

type fakeCUPS struct {
	mu       sync.Mutex
	jobs     []fakeJob
	ippState uint16
	httpCode int
	garbage  bool
	requests int
	auth     string
	op       uint16
	body     []byte
}

func ippAttr(b *bytes.Buffer, tag byte, name string, val []byte) {
	b.WriteByte(tag)
	_ = binary.Write(b, binary.BigEndian, uint16(len(name)))
	b.WriteString(name)
	_ = binary.Write(b, binary.BigEndian, uint16(len(val)))
	b.Write(val)
}

func (f *fakeCUPS) reply() []byte {
	var b bytes.Buffer
	b.Write([]byte{2, 0})
	_ = binary.Write(&b, binary.BigEndian, f.ippState)
	_ = binary.Write(&b, binary.BigEndian, uint32(1))
	b.WriteByte(ippTagOperation)
	ippAttr(&b, ippTagCharset, "attributes-charset", []byte("utf-8"))
	ippAttr(&b, ippTagLanguage, "attributes-natural-language", []byte("en"))
	for _, j := range f.jobs {
		b.WriteByte(ippTagJob)
		id := make([]byte, 4)
		binary.BigEndian.PutUint32(id, uint32(j.id))
		ippAttr(&b, ippTagInteger, "job-id", id)
		ippAttr(&b, ippTagURI, "job-printer-uri", []byte(j.printer))
		if j.nameWithLanguage {
			var v bytes.Buffer
			_ = binary.Write(&v, binary.BigEndian, uint16(5))
			v.WriteString("fr-FR")
			_ = binary.Write(&v, binary.BigEndian, uint16(len(j.name)))
			v.WriteString(j.name)
			ippAttr(&b, ippTagNameLang, "job-name", v.Bytes())
		} else if j.name != "" {
			ippAttr(&b, ippTagName, "job-name", []byte(j.name))
		}
		ippAttr(&b, ippTagName, "job-originating-user-name", []byte(j.user))
		ippAttr(&b, 0x23, "job-state", []byte{0, 0, 0, 9})
	}
	b.WriteByte(ippTagEnd)
	return b.Bytes()
}

func (f *fakeCUPS) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.requests++
	f.auth = r.Header.Get("Authorization")
	f.body = body
	if len(body) >= 4 {
		f.op = binary.BigEndian.Uint16(body[2:4])
	}
	if f.httpCode != 0 {
		w.WriteHeader(f.httpCode)
		return
	}
	w.Header().Set("Content-Type", "application/ipp")
	if f.garbage {
		_, _ = w.Write([]byte{2, 0, 0, 0, 0, 0, 0, 1, 0x02, 0x21, 0xff})
		return
	}
	_, _ = w.Write(f.reply())
}

func (f *fakeCUPS) set(fn func(f *fakeCUPS)) {
	f.mu.Lock()
	fn(f)
	f.mu.Unlock()
}

// shortDir keeps Unix socket paths under the 108-byte limit.
func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp(os.Getenv("TMPDIR"), "l5")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func startFakeCUPS(t *testing.T) (*fakeCUPS, string) {
	t.Helper()
	sock := filepath.Join(shortDir(t), "cups.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeCUPS{}
	srv := &http.Server{Handler: f}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return f, sock
}

func testPrinter(t *testing.T, sock string) (*PrintWatcher, *[]dlp.Event) {
	t.Helper()
	ResetStatus()
	var got []dlp.Event
	w := NewPrintWatcher(func(ev dlp.Event) { got = append(got, ev) })
	w.socket = sock
	w.clientConf = filepath.Join(t.TempDir(), "client.conf") // absent: the default local cupsd
	return w, &got
}

func TestPrintJobsAfterTheBaselineAreTheWindowsEvent(t *testing.T) {
	f, sock := startFakeCUPS(t)
	f.set(func(f *fakeCUPS) {
		f.jobs = []fakeJob{{1, "old.pdf", "bob", "ipp://localhost/printers/HP", false}, {2, "older.odt", "alice", "ipp://localhost/printers/HP", false}}
	})
	w, got := testPrinter(t, sock)
	ctx := context.Background()
	w.poll(ctx)
	if len(*got) != 0 {
		t.Fatalf("the jobs already in cupsd's history are the baseline: %+v", *got)
	}
	if Status(ChannelPrint) != StatusOn {
		t.Fatalf("status %q", Status(ChannelPrint))
	}
	f.set(func(f *fakeCUPS) {
		f.jobs = append(f.jobs,
			fakeJob{3, "payroll-2026.pdf", "alice", "ipp://localhost/printers/HP_LaserJet_4/", false},
			fakeJob{4, "Facture été.pdf", "bob", "ipp://localhost/printers/Canon", true},
			fakeJob{5, "", "carol", "ipp://localhost/printers/Canon", false})
	})
	w.poll(ctx)
	if len(*got) != 3 {
		t.Fatalf("events %+v", *got)
	}
	ev := (*got)[0]
	if ev.DestClass != domain.DestPrint || ev.Action != "open" || ev.Path != "payroll-2026.pdf" ||
		ev.FileName != "payroll-2026.pdf" || ev.DestLabel != "HP_LaserJet_4" || ev.LocalUser != "alice" ||
		!strings.HasPrefix(ev.CorrelationID, "ep-") || ev.OccurredAt == "" {
		t.Fatalf("event %+v", ev)
	}
	if e := (*got)[1]; e.FileName != "Facture été.pdf" || e.DestLabel != "Canon" || e.LocalUser != "bob" {
		t.Fatalf("nameWithLanguage event %+v", e)
	}
	if e := (*got)[2]; e.FileName != "print-job" || e.LocalUser != "carol" {
		t.Fatalf("unnamed job event %+v", e)
	}
	w.poll(ctx)
	if len(*got) != 3 {
		t.Fatalf("a job is reported once: %d events", len(*got))
	}
	f.mu.Lock()
	op, auth, body := f.op, f.auth, f.body
	f.mu.Unlock()
	if op != ippOpGetJobs || !strings.HasPrefix(auth, "PeerCred ") {
		t.Fatalf("request op 0x%04x auth %q", op, auth)
	}
	for _, want := range []string{"which-jobs", "all", "ipp://localhost/", "job-originating-user-name", "job-printer-uri", "requested-attributes"} {
		if !bytes.Contains(body, []byte(want)) {
			t.Errorf("Get-Jobs request lacks %q", want)
		}
	}
}

func TestPrintWithoutALocalCupsdSaysSo(t *testing.T) {
	w, got := testPrinter(t, filepath.Join(shortDir(t), "no-cups.sock"))
	w.poll(context.Background())
	if s := Status(ChannelPrint); s != "unsupported_no_cups" || len(*got) != 0 {
		t.Fatalf("status %q events %v", s, *got)
	}
	// A regular file where the socket should be is not a cupsd either.
	p := filepath.Join(shortDir(t), "cups.sock")
	_ = os.WriteFile(p, nil, 0o600)
	w.socket = p
	w.poll(context.Background())
	if s := Status(ChannelPrint); s != "unsupported_no_cups" {
		t.Fatalf("status %q", s)
	}
}

func TestPrintToARemoteCUPSServerIsNotSeenAndSaysSo(t *testing.T) {
	f, sock := startFakeCUPS(t)
	w, got := testPrinter(t, sock)
	for conf, want := range map[string]string{
		"# comment\nServerName print.example.org\n": "unsupported_remote_cups_server",
		"ServerName 192.0.2.10:631\n":               "unsupported_remote_cups_server",
		"servername [2001:db8::5]:631\n":            "unsupported_remote_cups_server",
		"ServerName localhost\n":                    StatusOn,
		"ServerName 127.0.0.1:631\n":                StatusOn,
		"ServerName " + sock + "\n":                 StatusOn,
		"Encryption Required\n":                     StatusOn,
	} {
		if err := os.WriteFile(w.clientConf, []byte(conf), 0o644); err != nil {
			t.Fatal(err)
		}
		w.socket = "/nonexistent/cups.sock"
		if !strings.Contains(conf, sock) {
			w.socket = sock
		}
		w.poll(context.Background())
		if s := Status(ChannelPrint); s != want {
			t.Errorf("client.conf %q: status %q, want %q", conf, s, want)
		}
	}
	// Remote server and no local cupsd at all.
	_ = os.WriteFile(w.clientConf, []byte("ServerName print.example.org\n"), 0o644)
	w.socket = "/nonexistent/cups.sock"
	w.poll(context.Background())
	if s := Status(ChannelPrint); s != "unsupported_remote_cups_server" {
		t.Fatalf("status %q", s)
	}
	_ = f
	_ = got
}

func TestPrintCupsdFailuresAreErrorsNotOn(t *testing.T) {
	f, sock := startFakeCUPS(t)
	w, got := testPrinter(t, sock)
	cases := []struct {
		set  func(f *fakeCUPS)
		want string
	}{
		{func(f *fakeCUPS) { f.httpCode = http.StatusInternalServerError }, "error_cups_http_500"},
		{func(f *fakeCUPS) { f.httpCode = 0; f.ippState = 0x0403 }, "error_ipp_0x0403"},
		{func(f *fakeCUPS) { f.ippState = 0; f.garbage = true }, "error_ipp_malformed"},
	}
	for _, c := range cases {
		f.set(c.set)
		w.poll(context.Background())
		if s := Status(ChannelPrint); s != c.want {
			t.Errorf("status %q, want %q", s, c.want)
		}
	}
	f.set(func(f *fakeCUPS) { f.garbage = false })
	w.poll(context.Background())
	if s := Status(ChannelPrint); s != StatusOn || len(*got) != 0 {
		t.Fatalf("recovered: status %q events %v", s, *got)
	}
}

func TestPrintAsksCupsdOnlyWhileVisibilityAsks(t *testing.T) {
	f, sock := startFakeCUPS(t)
	f.set(func(f *fakeCUPS) { f.jobs = []fakeJob{{7, "a.pdf", "bob", "ipp://localhost/printers/P", false}} })
	w, got := testPrinter(t, sock)
	on := false
	w.Enabled = func() bool { return on }
	w.poll(context.Background())
	f.mu.Lock()
	n := f.requests
	f.mu.Unlock()
	if n != 0 || Status(ChannelPrint) != "" {
		t.Fatalf("visibility off: %d requests, status %q", n, Status(ChannelPrint))
	}
	on = true
	w.poll(context.Background()) // baseline
	f.set(func(f *fakeCUPS) {
		f.jobs = append(f.jobs, fakeJob{8, "b.pdf", "bob", "ipp://localhost/printers/P", false})
	})
	on = false
	w.poll(context.Background())
	on = true
	w.poll(context.Background()) // a new baseline: job 8 printed while the channel was off
	if len(*got) != 0 {
		t.Fatalf("events %+v", *got)
	}
}
