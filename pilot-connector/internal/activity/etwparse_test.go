package activity

import (
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
	"unicode/utf16"
	"unsafe"
)

// AS-5 event parsing, on SYNTHETIC events only (etw_helpers_test.go): payloads and event
// descriptions built here from the published Kernel-Process field list, never recorded ones.

const synthImage = `\Device\HarddiskVolume3\Program Files\Example\example.exe`

func synth() synthStart {
	return synthStart{pid: 4242, parent: 1000, session: 2, created: filetimeOf(t0.Add(time.Second)), image: synthImage}
}

func TestParseStartReadsTheFiveFieldsOfEachVersion(t *testing.T) {
	for v := 0; v <= 2; v++ {
		var out startSlot
		if err := parseStart(builtinLayouts[uint8(v)], synth().payload(t, v), 8, &out); err != nil {
			t.Fatalf("v%d: %v", v, err)
		}
		if out.pid != 4242 || out.session != 2 || out.created != int64(filetimeOf(t0.Add(time.Second))) {
			t.Fatalf("v%d: pid %d session %d created %d", v, out.pid, out.session, out.created)
		}
		if got := string(utf16.Decode(out.path[:out.pathLen])); got != synthImage || out.truncated {
			t.Fatalf("v%d: image %q truncated %v", v, got, out.truncated)
		}
	}
}

// The parent PID sits between the kept fields: it is walked over, never kept (design §1.2).
func TestTheSlotKeepsNoParentOrOtherField(t *testing.T) {
	want := []string{"pid", "session", "created", "sidLen", "pathLen", "truncated", "sid", "path"}
	var got []string
	ty := reflect.TypeOf(startSlot{})
	for i := 0; i < ty.NumField(); i++ {
		got = append(got, ty.Field(i).Name)
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("slot fields %v, want %v", got, want)
	}
}

func TestParseStartRefusesMalformedAndTruncatedEvents(t *testing.T) {
	for v := 0; v <= 2; v++ {
		full := synth().payload(t, v)
		// Cut anywhere before the end of ImageName's terminator: never a partial read.
		end := strings.Index(string(full), string(appendUTF16Z(nil, synthImage))) + len(appendUTF16Z(nil, synthImage))
		if end < len(appendUTF16Z(nil, synthImage)) {
			t.Fatal("image not found in the synthetic payload")
		}
		for cut := 0; cut < end; cut++ {
			var out startSlot
			if err := parseStart(builtinLayouts[uint8(v)], full[:cut], 8, &out); err == nil {
				t.Fatalf("v%d cut at %d of %d: parsed", v, cut, end)
			}
		}
	}
	var out startSlot
	empty := synth()
	empty.image = ""
	if parseStart(builtinLayouts[0], empty.payload(t, 0), 8, &out) == nil {
		t.Fatal("an empty image name parsed")
	}
	bad := synth().payload(t, 2)
	at := 4 + 8 + 8 + 4 + 8 + 4 + 4 + 4 + 4 // MandatoryLabel
	bad[at] = 2                             // SID revision 2 does not exist
	if parseStart(builtinLayouts[2], bad, 8, &out) == nil {
		t.Fatal("a bad SID revision parsed")
	}
	bad[at], bad[at+1] = 1, 40 // 40 sub-authorities: longer than any SID
	if parseStart(builtinLayouts[2], bad, 8, &out) == nil {
		t.Fatal("an oversized SID parsed")
	}
	odd := synth().payload(t, 0)
	odd = odd[:len(odd)-1] // the terminator's last byte is missing
	if parseStart(builtinLayouts[0], odd, 8, &out) == nil {
		t.Fatal("a half terminator parsed")
	}
}

func TestALongImagePathIsMarkedTruncated(t *testing.T) {
	s := synth()
	s.image = `\Device\HarddiskVolume3\` + strings.Repeat(`deep\`, 700) + "x.exe"
	var out startSlot
	if err := parseStart(builtinLayouts[0], s.payload(t, 0), 8, &out); err != nil {
		t.Fatal(err)
	}
	if !out.truncated || out.pathLen != maxImage {
		t.Fatalf("truncated %v, %d units", out.truncated, out.pathLen)
	}
}

func TestTheLayoutComesFromTheSystemsDescription(t *testing.T) {
	l, err := layoutFromEventInfo(buildEventInfo(v2Props))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(l.props, builtinLayouts[2].props) {
		t.Fatalf("layout %+v\nwant   %+v", l.props, builtinLayouts[2].props)
	}
	// A later version with a field added before ImageName: the description says where it is.
	v3 := append([]teiProp{}, v2Props[:10]...)
	v3 = append(v3, teiProp{"SomeNewGuid", inGUID, 0, 0})
	v3 = append(v3, v2Props[10:]...)
	l, err = layoutFromEventInfo(buildEventInfo(v3))
	if err != nil {
		t.Fatal(err)
	}
	full := synth().payload(t, 2)
	at := strings.Index(string(full), string(appendUTF16Z(nil, synthImage)))
	data := append(append(append([]byte{}, full[:at]...), make([]byte, 16)...), full[at:]...)
	var out startSlot
	if err := parseStart(l, data, 8, &out); err != nil {
		t.Fatal(err)
	}
	if got := string(utf16.Decode(out.path[:out.pathLen])); got != synthImage || out.session != 2 || out.pid != 4242 {
		t.Fatalf("got %q session %d pid %d", got, out.session, out.pid)
	}
}

func TestADescriptionThatCannotBeWalkedIsRefused(t *testing.T) {
	cases := map[string][]teiProp{
		"struct before the image": {v2Props[0], v2Props[1], v2Props[2], {"Blob", inUint32, propertyStruct, 0}, v2Props[5], v2Props[10]},
		"array before the image":  {v2Props[0], v2Props[2], {"List", inUint32, propertyFixedCount, 4}, v2Props[5], v2Props[10]},
		"counted length":          {v2Props[0], v2Props[2], {"Bytes", 14, propertyParamLength, 0}, v2Props[5], v2Props[10]},
		"no image":                v2Props[:10],
		"image is ANSI":           {v2Props[0], v2Props[2], v2Props[5], {"ImageName", inAnsiString, 0, 0}},
		"pid is 64-bit":           {{"ProcessID", inUint64, 0, 0}, v2Props[2], v2Props[5], v2Props[10]},
		"unknown in-type":         {v2Props[0], {"Odd", 300, 0, 0}, v2Props[2], v2Props[5], v2Props[10]},
		"session twice":           {v2Props[0], v2Props[2], v2Props[5], v2Props[5], v2Props[10]},
	}
	for name, props := range cases {
		if _, err := layoutFromEventInfo(buildEventInfo(props)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	good := buildEventInfo(v2Props)
	for _, cut := range []int{0, 50, teiHeaderSize, teiHeaderSize + 3*teiPropertySize} {
		if _, err := layoutFromEventInfo(good[:cut]); err == nil {
			t.Errorf("cut at %d: accepted", cut)
		}
	}
	bad := append([]byte{}, good...)
	le.PutUint32(bad[teiHeaderSize+4:], uint32(len(bad)+100)) // a name past the end
	if _, err := layoutFromEventInfo(bad); err == nil {
		t.Error("a name offset past the end was accepted")
	}
}

func TestSIDsAreFormatted(t *testing.T) {
	for _, s := range []string{sidOne, "S-1-5-18", "S-1-12-1-1000000001-1000000002-1000000003-1000000004", "S-1-16-8192"} {
		got, err := sidString(sidBytes(t, s))
		if err != nil || got != s {
			t.Fatalf("%s: got %q, %v", s, got, err)
		}
	}
	b := sidBytes(t, sidOne)
	for _, bad := range [][]byte{nil, b[:7], b[:len(b)-1], append([]byte{2}, b[1:]...)} {
		if _, err := sidString(bad); err == nil {
			t.Fatalf("%x: formatted", bad)
		}
	}
}

func TestTheCallbackKeepsProcessStartsOfAPersonsSession(t *testing.T) {
	ring := newStartRing(8)
	c := newStartConsumer(ring)
	sid := sidBytes(t, sidOne)
	c.onRecord(&newSynthRecord(2, synth().payload(t, 2), sid).rec)

	other := newSynthRecord(2, synth().payload(t, 2), sid)
	other.rec.EventHeader.EventDescriptor.ID = 2 // ProcessStop
	c.onRecord(&other.rec)
	foreign := newSynthRecord(2, synth().payload(t, 2), sid)
	foreign.rec.EventHeader.ProviderID.Data1++ // another provider
	c.onRecord(&foreign.rec)
	s0 := synth()
	s0.session = 0
	c.onRecord(&newSynthRecord(2, s0.payload(t, 2), sid).rec) // session 0: services

	var got startSlot
	if !ring.pop(&got) {
		t.Fatal("nothing in the ring")
	}
	if ring.pop(&startSlot{}) {
		t.Fatal("a stop, another provider or session 0 reached the ring")
	}
	if s, _ := sidString(got.sid[:got.sidLen]); s != sidOne || got.session != 2 || got.pid != 4242 {
		t.Fatalf("slot sid %s session %d pid %d", s, got.session, got.pid)
	}
	if c.unparsed.Load() != 0 {
		t.Fatalf("unparsed %d", c.unparsed.Load())
	}
}

func TestEventsThatCannotBeReadAreCountedLost(t *testing.T) {
	saved := eventInfoOf
	defer func() { eventInfoOf = saved }()
	eventInfoOf = nil

	ring := newStartRing(8)
	c := newStartConsumer(ring)
	sid := sidBytes(t, sidOne)
	c.onRecord(&newSynthRecord(2, synth().payload(t, 2), nil).rec)              // no SID item
	c.onRecord(&newSynthRecord(2, synth().payload(t, 2)[:20], sid).rec)         // cut short
	c.onRecord(&newSynthRecord(9, synth().payload(t, 2), sid).rec)              // a version nobody describes
	c.onRecord(&newSynthRecord(9, synth().payload(t, 2), sid).rec)              // the same, logged once
	c.onRecord(&newSynthRecord(2, nil, sid).rec)                                // no payload
	c.onRecord(&newSynthRecord(2, synth().payload(t, 2), make([]byte, 80)).rec) // SID too long
	if n := c.unparsed.Load(); n != 6 {
		t.Fatalf("unparsed %d, want 6", n)
	}
	if ring.pop(&startSlot{}) {
		t.Fatal("an unreadable event reached the ring")
	}
}

func TestTheDescriptionIsReadOncePerVersion(t *testing.T) {
	saved := eventInfoOf
	defer func() { eventInfoOf = saved }()
	asked := map[uint8]int{}
	eventInfoOf = func(rec *eventRecord) ([]byte, error) {
		asked[rec.EventHeader.EventDescriptor.Version]++
		return buildEventInfo(v2Props), nil
	}
	ring := newStartRing(16)
	c := newStartConsumer(ring)
	sid := sidBytes(t, sidOne)
	for i := 0; i < 3; i++ {
		c.onRecord(&newSynthRecord(5, synth().payload(t, 2), sid).rec)
		c.onRecord(&newSynthRecord(2, synth().payload(t, 2), sid).rec)
	}
	if asked[5] != 1 || asked[2] != 1 {
		t.Fatalf("asked %v, want once per version", asked)
	}
	n := 0
	for ring.pop(&startSlot{}) {
		n++
	}
	if n != 6 || c.unparsed.Load() != 0 {
		t.Fatalf("%d in the ring, %d unparsed", n, c.unparsed.Load())
	}
}

// Design §3.11: the callback copies and returns. No allocation once a version is known, and far
// under 50 µs per event.
func TestTheCallbackDoesNotAllocateAndIsFast(t *testing.T) {
	ring := newStartRing(4)
	c := newStartConsumer(ring)
	r := newSynthRecord(2, synth().payload(t, 2), sidBytes(t, sidOne))
	c.onRecord(&r.rec) // learn v2
	var slot startSlot
	ring.pop(&slot)
	allocs := testing.AllocsPerRun(1000, func() {
		c.onRecord(&r.rec)
		ring.pop(&slot)
	})
	if allocs != 0 {
		t.Fatalf("%.1f allocations per event", allocs)
	}
	const n = 20000
	start := time.Now()
	for i := 0; i < n; i++ {
		c.onRecord(&r.rec)
		ring.pop(&slot)
	}
	if per := time.Since(start) / n; per >= 50*time.Microsecond {
		t.Fatalf("%v per event", per)
	}
	runtime.KeepAlive(r)
}

// The structures handed to the trace API have the Windows amd64 layout.
func TestTraceStructuresHaveTheWindowsLayout(t *testing.T) {
	if runtime.GOARCH != "amd64" {
		t.Skip("the agent ships amd64 only; these are the amd64 layouts")
	}
	sizes := map[string][2]uintptr{
		"EVENT_TRACE_PROPERTIES":          {unsafe.Sizeof(eventTraceProperties{}), 120},
		"EVENT_TRACE_LOGFILEW":            {unsafe.Sizeof(traceLogfile{}), 448},
		"EVENT_RECORD":                    {unsafe.Sizeof(eventRecord{}), 112},
		"EVENT_HEADER":                    {unsafe.Sizeof(eventHeader{}), 80},
		"EVENT_HEADER_EXTENDED_DATA_ITEM": {unsafe.Sizeof(extendedItem{}), 16},
		"ENABLE_TRACE_PARAMETERS":         {unsafe.Sizeof(enableParams{}), 48},
		"TRACE_LOGFILE_HEADER":            {unsafe.Sizeof(traceLogfileHeader{}), 280},
		"EVENT_TRACE":                     {unsafe.Sizeof(eventTrace{}), 88},
	}
	for name, s := range sizes {
		if s[0] != s[1] {
			t.Errorf("%s: %d bytes, want %d", name, s[0], s[1])
		}
	}
	var p eventTraceProperties
	var lf traceLogfile
	var rec eventRecord
	offs := map[string][2]uintptr{
		"props.EventsLost":          {unsafe.Offsetof(p.EventsLost), 88},
		"props.RealTimeBuffersLost": {unsafe.Offsetof(p.RealTimeBuffersLost), 100},
		"props.LogFileNameOffset":   {unsafe.Offsetof(p.LogFileNameOffset), 112},
		"props.LoggerNameOffset":    {unsafe.Offsetof(p.LoggerNameOffset), 116},
		"logfile.LogfileHeader":     {unsafe.Offsetof(lf.LogfileHeader), 120},
		"logfile.EventCallback":     {unsafe.Offsetof(lf.EventCallback), 424},
		"logfile.Context":           {unsafe.Offsetof(lf.Context), 440},
		"record.ExtendedDataCount":  {unsafe.Offsetof(rec.ExtendedDataCount), 84},
		"record.UserData":           {unsafe.Offsetof(rec.UserData), 96},
	}
	for name, o := range offs {
		if o[0] != o[1] {
			t.Errorf("%s at %d, want %d", name, o[0], o[1])
		}
	}
}
