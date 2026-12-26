package activity

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"
)

// Fakes for the program-start source (AS-5). SYNTHETIC DATA ONLY: every event, payload, event
// description, SID, path and hash below is built here from the published Kernel-Process field
// list. None is a recorded event; no real person, PC or file.

var le = binary.LittleEndian

// sidBytes encodes "S-1-5-21-…" as a binary SID.
func sidBytes(t testing.TB, s string) []byte {
	t.Helper()
	parts := strings.Split(s, "-")
	if len(parts) < 3 || parts[0] != "S" || parts[1] != "1" {
		t.Fatalf("bad test SID %q", s)
	}
	auth, err := strconv.ParseUint(parts[2], 10, 48)
	if err != nil {
		t.Fatal(err)
	}
	b := []byte{1, byte(len(parts) - 3)}
	for i := 5; i >= 0; i-- {
		b = append(b, byte(auth>>(8*i)))
	}
	for _, p := range parts[3:] {
		v, err := strconv.ParseUint(p, 10, 32)
		if err != nil {
			t.Fatal(err)
		}
		b = le.AppendUint32(b, uint32(v))
	}
	return b
}

func appendUTF16Z(b []byte, s string) []byte {
	for _, u := range utf16.Encode([]rune(s)) {
		b = le.AppendUint16(b, u)
	}
	return le.AppendUint16(b, 0)
}

// synthStart is a synthetic ProcessStart.
type synthStart struct {
	pid, parent, session uint32
	created              uint64
	image                string
}

// payload builds the synthetic user data of ProcessStart version v (0, 1 or 2), fields after
// ImageName included, as the published layout has them.
func (s synthStart) payload(t testing.TB, v int) []byte {
	t.Helper()
	b := le.AppendUint32(nil, s.pid)
	if v >= 2 {
		b = le.AppendUint64(b, 0x1111) // ProcessSequenceNumber
	}
	b = le.AppendUint64(b, s.created)
	b = le.AppendUint32(b, s.parent)
	if v >= 2 {
		b = le.AppendUint64(b, 0x1110) // ParentProcessSequenceNumber
	}
	b = le.AppendUint32(b, s.session)
	if v >= 1 {
		b = le.AppendUint32(b, 0) // Flags
	}
	if v >= 2 {
		b = le.AppendUint32(b, 1)                    // ProcessTokenElevationType
		b = le.AppendUint32(b, 0)                    // ProcessTokenIsElevated
		b = append(b, sidBytes(t, "S-1-16-8192")...) // MandatoryLabel (medium)
	}
	b = appendUTF16Z(b, s.image)
	if v >= 1 {
		b = le.AppendUint32(b, 0xABCD)     // ImageChecksum
		b = le.AppendUint32(b, 0x5F000000) // TimeDateStamp
		b = appendUTF16Z(b, "")            // PackageFullName
		b = appendUTF16Z(b, "")            // PackageRelativeAppId
	}
	return b
}

// synthRecord is a synthetic EVENT_RECORD with its user data and SID item, all in Go memory.
type synthRecord struct {
	rec  eventRecord
	data []byte
	sid  []byte
	ext  [2]extendedItem
}

func newSynthRecord(version uint8, data, sid []byte) *synthRecord {
	r := &synthRecord{data: data, sid: sid}
	r.rec.EventHeader.ProviderID = kernelProcessProvider
	r.rec.EventHeader.EventDescriptor = eventDescriptor{ID: eventProcessStart, Version: version, Level: levelInformation, Keyword: keywordProcess}
	r.rec.EventHeader.Flags = 0x0040 // 64-bit header
	if len(data) > 0 {
		r.rec.UserData = unsafe.Pointer(&r.data[0])
		r.rec.UserDataLength = uint16(len(data))
	}
	// A first item of another type, so the SID item has to be looked for.
	r.ext[0] = extendedItem{ExtType: 0x0005, DataSize: 0}
	n := 1
	if len(sid) > 0 {
		r.ext[1] = extendedItem{ExtType: extTypeSID, DataSize: uint16(len(sid)), DataPtr: unsafe.Pointer(&r.sid[0])}
		n = 2
	}
	r.rec.ExtendedData = unsafe.Pointer(&r.ext[0])
	r.rec.ExtendedDataCount = uint16(n)
	return r
}

// teiProp is one property of a synthetic TRACE_EVENT_INFO.
type teiProp struct {
	name   string
	inType uint16
	flags  uint32
	count  uint16
}

// buildEventInfo builds a synthetic TRACE_EVENT_INFO: header, property array, then the names.
func buildEventInfo(props []teiProp) []byte {
	buf := make([]byte, teiHeaderSize+len(props)*teiPropertySize)
	le.PutUint32(buf[100:], uint32(len(props)))
	le.PutUint32(buf[teiTopLevelAt:], uint32(len(props)))
	for i, p := range props {
		at := teiHeaderSize + i*teiPropertySize
		le.PutUint32(buf[at:], p.flags)
		le.PutUint32(buf[at+4:], uint32(len(buf)))
		le.PutUint16(buf[at+8:], p.inType)
		c := p.count
		if c == 0 {
			c = 1
		}
		le.PutUint16(buf[at+16:], c)
		buf = appendUTF16Z(buf, p.name)
	}
	return buf
}

// v2Props is the ProcessStart v2 field list as the system's description would give it.
var v2Props = []teiProp{
	{"ProcessID", inUint32, 0, 0}, {"ProcessSequenceNumber", inUint64, 0, 0}, {"CreateTime", inFiletime, 0, 0},
	{"ParentProcessID", inUint32, 0, 0}, {"ParentProcessSequenceNumber", inUint64, 0, 0}, {"SessionID", inUint32, 0, 0},
	{"Flags", inUint32, 0, 0}, {"ProcessTokenElevationType", inUint32, 0, 0}, {"ProcessTokenIsElevated", inUint32, 0, 0},
	{"MandatoryLabel", inSID, 0, 0}, {"ImageName", inUnicodeString, 0, 0}, {"ImageChecksum", inUint32, 0, 0},
	{"TimeDateStamp", inUint32, 0, 0}, {"PackageFullName", inUnicodeString, 0, 0}, {"PackageRelativeAppId", inUnicodeString, 0, 0},
}

// filetimeOf is t as a FILETIME.
func filetimeOf(t time.Time) uint64 { return uint64(t.UnixNano()/100 + filetimeEpoch) }

// --- The trace API, faked ----------------------------------------------------------------------

type fakeCalls struct {
	mu       sync.Mutex
	log      []string
	sessions map[string]bool // the sessions running on the fake PC
	props    []eventTraceProperties
	enables  []providerEnable
	logfiles []*traceLogfile
	consumer *startConsumer
	done     chan struct{} // closed when the open consumer must return
	doneOnce *sync.Once

	existsOnce bool   // the first start finds a session of the same name
	enableErr  error  // enable fails
	lostNow    uint32 // what a query says was lost
	lostAtStop uint32 // what the stop says was lost
	handle     uint64
}

func newFakeCalls() *fakeCalls { return &fakeCalls{sessions: map[string]bool{}} }

func (f *fakeCalls) record(s string) { f.log = append(f.log, s) }

func (f *fakeCalls) calls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.log...)
}

func (f *fakeCalls) running(name string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.sessions[name]
}

func (f *fakeCalls) startSession(name string, sp *sessionProps) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("start " + name)
	f.props = append(f.props, sp.P)
	if f.existsOnce || f.sessions[name] {
		f.existsOnce = false
		f.sessions[name] = true
		return 0, errSessionExists
	}
	f.sessions[name] = true
	f.handle++
	return f.handle, nil
}

func (f *fakeCalls) controlSession(h uint64, name string, sp *sessionProps, code uint32) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch code {
	case controlQuery:
		if !f.sessions[name] {
			return errSessionNotFound
		}
		sp.P.EventsLost = f.lostNow
		return nil
	case controlStop:
		f.record("stop " + name)
		if !f.sessions[name] {
			return errSessionNotFound
		}
		delete(f.sessions, name)
		sp.P.EventsLost = f.lostAtStop
		f.endConsumerLocked()
		return nil
	}
	return fmt.Errorf("unexpected control code %d", code)
}

func (f *fakeCalls) enableProvider(h uint64, e *providerEnable) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("enable")
	f.enables = append(f.enables, *e)
	return f.enableErr
}

func (f *fakeCalls) openConsumer(lf *traceLogfile, c *startConsumer) (uint64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("open " + utf16Ptr(lf.LoggerName))
	f.logfiles = append(f.logfiles, lf)
	f.consumer = c
	f.done, f.doneOnce = make(chan struct{}), &sync.Once{}
	return 1000 + f.handle, nil
}

func (f *fakeCalls) consumeEvents(h uint64) error {
	f.mu.Lock()
	done := f.done
	f.mu.Unlock()
	<-done
	return nil
}

func (f *fakeCalls) closeConsumer(h uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.record("close")
	f.endConsumerLocked()
	f.consumer = nil
	return nil
}

func (f *fakeCalls) endConsumerLocked() {
	if f.doneOnce != nil {
		done := f.done
		f.doneOnce.Do(func() { close(done) })
	}
}

// stopOutside: someone ran "logman stop Amastan-Activity" (AG-T11).
func (f *fakeCalls) stopOutside() {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.sessions, SessionName)
	f.endConsumerLocked()
}

// deliver hands a synthetic record to the open consumer, as the trace callback does.
func (f *fakeCalls) deliver(t testing.TB, r *synthRecord) {
	t.Helper()
	f.mu.Lock()
	c := f.consumer
	f.mu.Unlock()
	if c == nil {
		t.Fatal("no consumer is open")
	}
	c.onRecord(&r.rec)
}

// --- The PC, faked, for enrichment -----------------------------------------------------------

type fakeFile struct {
	size, mtime int64
	content     []byte // nil: size zero bytes
}

type fakeOS struct {
	t        *testing.T
	mu       sync.Mutex
	devs     map[string]string
	removed  map[string]bool // drive → removable
	profiles map[string]string
	pf       []folderVar
	files    map[string]*fakeFile // by lower-case path

	sig, publisher, original string

	devCalls, stats, opens, reads, sigCalls, verCalls int
	opened                                            []string
	noRead                                            bool // any read fails the test

	// The new process's token user (AS-5 follow-up, elevated starts): by PID; a PID not listed
	// is a process already gone. userCalls counts the opens of a process.
	users     map[uint32]string
	userCalls int
	userAsked [][2]int64 // pid, create time
}

func newFakeOS(t *testing.T) *fakeOS {
	return &fakeOS{
		t:        t,
		devs:     map[string]string{`\Device\HarddiskVolume3`: "C:", `\Device\HarddiskVolume12`: "D:", `\Device\HarddiskVolume7`: "E:"},
		removed:  map[string]bool{"E:": true},
		profiles: map[string]string{sidOne: `C:\Users\user.one`},
		pf:       []folderVar{{`C:\Program Files (x86)`, "%PROGRAMFILES(X86)%"}, {`C:\Program Files`, "%PROGRAMFILES%"}},
		files:    map[string]*fakeFile{},
		sig:      sigEmbedded, publisher: "Example Publisher", original: "Example.exe",
	}
}

func (o *fakeOS) add(path string, f *fakeFile) {
	o.mu.Lock()
	o.files[strings.ToLower(path)] = f
	o.mu.Unlock()
}

func (o *fakeOS) count(p *int) int {
	o.mu.Lock()
	defer o.mu.Unlock()
	return *p
}

func (o *fakeOS) devices() map[string]string {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.devCalls++
	out := map[string]string{}
	for k, v := range o.devs {
		out[k] = v
	}
	return out
}

func (o *fakeOS) removable(drive string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.removed[drive]
}

func (o *fakeOS) profileDir(session uint32, sid string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	return o.profiles[sid]
}

func (o *fakeOS) programFiles() []folderVar { return o.pf }

func (o *fakeOS) stat(path string) (int64, int64, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.stats++
	f := o.files[strings.ToLower(path)]
	if f == nil {
		return 0, 0, fmt.Errorf("no file %s", path)
	}
	return f.size, f.mtime, nil
}

func (o *fakeOS) open(path string) (io.ReadCloser, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.opens++
	o.opened = append(o.opened, path)
	f := o.files[strings.ToLower(path)]
	if f == nil {
		return nil, fmt.Errorf("no file %s", path)
	}
	var r io.Reader = &zeroReader{n: f.size}
	if f.content != nil {
		r = bytes.NewReader(f.content)
	}
	return &countingReader{o: o, r: r}, nil
}

func (o *fakeOS) processUser(pid uint32, created int64) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.userCalls++
	o.userAsked = append(o.userAsked, [2]int64{int64(pid), created})
	if u, ok := o.users[pid]; ok {
		return u, nil
	}
	return "", errProcessGone
}

func (o *fakeOS) signature(path string) (string, string) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.sigCalls++
	return o.sig, o.publisher
}

func (o *fakeOS) originalName(path string) string {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.verCalls++
	return o.original
}

type zeroReader struct{ n int64 }

func (z *zeroReader) Read(p []byte) (int, error) {
	if z.n <= 0 {
		return 0, io.EOF
	}
	if int64(len(p)) > z.n {
		p = p[:z.n]
	}
	clear(p)
	z.n -= int64(len(p))
	return len(p), nil
}

type countingReader struct {
	o *fakeOS
	r io.Reader
}

func (c *countingReader) Read(p []byte) (int, error) {
	c.o.mu.Lock()
	c.o.reads++
	noRead := c.o.noRead
	c.o.mu.Unlock()
	if noRead {
		c.o.t.Errorf("a file over the cap was read")
		return 0, io.ErrUnexpectedEOF
	}
	return c.r.Read(p)
}

func (c *countingReader) Close() error { return nil }

// slotFor builds a ring slot as the callback would, for the enrichment tests.
func slotFor(t testing.TB, sid string, session uint32, nt string, created time.Time) *startSlot {
	t.Helper()
	s := &startSlot{session: session, pid: 4242}
	if !created.IsZero() {
		s.created = int64(filetimeOf(created))
	}
	b := sidBytes(t, sid)
	s.sidLen = uint8(copy(s.sid[:], b))
	u := utf16.Encode([]rune(nt))
	if len(u) > maxImage {
		u, s.truncated = u[:maxImage], true
	}
	s.pathLen = uint16(copy(s.path[:], u))
	return s
}

// utf16Ptr reads a NUL-terminated UTF-16 string, unit by unit.
func utf16Ptr(p *uint16) string {
	var u []uint16
	for i := 0; p != nil && i < 1024; i++ {
		c := *(*uint16)(unsafe.Add(unsafe.Pointer(p), 2*i))
		if c == 0 {
			break
		}
		u = append(u, c)
	}
	return string(utf16.Decode(u))
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}
