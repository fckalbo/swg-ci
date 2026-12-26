package activity

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf16"
	"unsafe"
)

// Reading a Kernel-Process ProcessStart event (id 1). The trace callback keeps five fields and
// nothing else: the new process's PID, session and create time, its image path, and the user
// SID the session's SID option adds. The parent, the command line, the token and the package are
// skipped over and never copied.
//
// The payload layout comes from the system's own description of the event (the TDH event
// information, read once per event version, see eventInfoOf), and falls back to the published
// layouts of versions 0 to 2. Until WN-T02 runs on a PC, both are unit-tested on synthetic events
// only.

type propKind uint8

const (
	propFixed   propKind = iota // a fixed number of bytes
	propPointer                 // pointer-sized (from the event header)
	propUTF16Z                  // NUL-terminated UTF-16
	propAnsiZ                   // NUL-terminated bytes
	propSID                     // a binary SID, its length from its sub-authority count
)

type propRole uint8

const (
	roleSkip propRole = iota
	rolePID
	roleCreateTime
	roleSession
	roleImage
)

type startProp struct {
	kind propKind
	size int // propFixed only
	role propRole
}

// startLayout is how to walk one event version's payload up to the last field kept.
type startLayout struct {
	props []startProp
	bad   bool // this version cannot be read: its events are counted as lost
}

var (
	pU32    = startProp{kind: propFixed, size: 4}
	pU64    = startProp{kind: propFixed, size: 8}
	pPID    = startProp{kind: propFixed, size: 4, role: rolePID}
	pCreate = startProp{kind: propFixed, size: 8, role: roleCreateTime}
	pSess   = startProp{kind: propFixed, size: 4, role: roleSession}
	pImage  = startProp{kind: propUTF16Z, role: roleImage}
	pSID    = startProp{kind: propSID}
)

// builtinLayouts are the published ProcessStart payloads, used only when the system's description
// cannot be read. Fields after ImageName are never walked.
//
//	v0: ProcessID, CreateTime, ParentProcessID, SessionID, ImageName
//	v1: ProcessID, CreateTime, ParentProcessID, SessionID, Flags, ImageName, ...
//	v2: ProcessID, ProcessSequenceNumber, CreateTime, ParentProcessID, ParentProcessSequenceNumber,
//	    SessionID, Flags, ProcessTokenElevationType, ProcessTokenIsElevated, MandatoryLabel, ImageName, ...
var builtinLayouts = map[uint8]*startLayout{
	0: {props: []startProp{pPID, pCreate, pU32, pSess, pImage}},
	1: {props: []startProp{pPID, pCreate, pU32, pSess, pU32, pImage}},
	2: {props: []startProp{pPID, pU64, pCreate, pU32, pU64, pSess, pU32, pU32, pU32, pSID, pImage}},
}

// TDH in-types (tdh.h) the walk can step over.
const (
	inUnicodeString = 1
	inAnsiString    = 2
	inInt8          = 3
	inUint8         = 4
	inInt16         = 5
	inUint16        = 6
	inInt32         = 7
	inUint32        = 8
	inInt64         = 9
	inUint64        = 10
	inFloat         = 11
	inDouble        = 12
	inBoolean       = 13
	inGUID          = 15
	inPointer       = 16
	inFiletime      = 17
	inSystemtime    = 18
	inSID           = 19
	inHexInt32      = 20
	inHexInt64      = 21
)

// Property flags (PROPERTY_FLAGS) that make a property something other than one plain value.
const (
	propertyStruct      = 0x1
	propertyParamLength = 0x2
	propertyParamCount  = 0x4
	propertyWBEMXml     = 0x8
	propertyFixedLength = 0x10
	propertyFixedCount  = 0x20
)

const (
	teiHeaderSize   = 112 // TRACE_EVENT_INFO up to EventPropertyInfoArray
	teiPropertySize = 24  // EVENT_PROPERTY_INFO
	teiTopLevelAt   = 104
)

var errLayout = errors.New("activity: the event's layout cannot be read")

// layoutFromEventInfo builds the walk from a TRACE_EVENT_INFO buffer: the top-level properties in
// order, up to the last of ProcessID, CreateTime, SessionID and ImageName. Anything before them
// that is not one plain value (a struct, an array, a counted length) makes the layout unusable.
func layoutFromEventInfo(buf []byte) (*startLayout, error) {
	if len(buf) < teiHeaderSize {
		return nil, errLayout
	}
	top := int(binary.LittleEndian.Uint32(buf[teiTopLevelAt:]))
	if top <= 0 || top > 256 || teiHeaderSize+top*teiPropertySize > len(buf) {
		return nil, errLayout
	}
	l := &startLayout{}
	found := map[propRole]bool{}
	for i := 0; i < top && len(found) < 4; i++ {
		p := buf[teiHeaderSize+i*teiPropertySize:]
		flags := binary.LittleEndian.Uint32(p[0:])
		nameAt := int(binary.LittleEndian.Uint32(p[4:]))
		inType := binary.LittleEndian.Uint16(p[8:])
		count := binary.LittleEndian.Uint16(p[16:])
		name, ok := utf16Name(buf, nameAt)
		if !ok {
			return nil, errLayout
		}
		if flags&(propertyStruct|propertyParamLength|propertyParamCount|propertyWBEMXml|propertyFixedLength) != 0 ||
			(flags&propertyFixedCount != 0 && count != 1) {
			return nil, fmt.Errorf("%w: %s is not one plain value", errLayout, name)
		}
		sp, ok := propForInType(inType)
		if !ok {
			return nil, fmt.Errorf("%w: %s has in-type %d", errLayout, name, inType)
		}
		switch name {
		case "ProcessID":
			sp.role = rolePID
		case "CreateTime":
			sp.role = roleCreateTime
		case "SessionID":
			sp.role = roleSession
		case "ImageName":
			sp.role = roleImage
		}
		if sp.role != roleSkip {
			if found[sp.role] || !roleFits(sp) {
				return nil, fmt.Errorf("%w: %s has in-type %d", errLayout, name, inType)
			}
			found[sp.role] = true
		}
		l.props = append(l.props, sp)
	}
	if len(found) < 4 {
		return nil, fmt.Errorf("%w: a field is missing", errLayout)
	}
	return l, nil
}

func roleFits(p startProp) bool {
	switch p.role {
	case rolePID, roleSession:
		return p.kind == propFixed && p.size == 4
	case roleCreateTime:
		return p.kind == propFixed && p.size == 8
	case roleImage:
		return p.kind == propUTF16Z
	}
	return true
}

func propForInType(t uint16) (startProp, bool) {
	switch t {
	case inInt8, inUint8:
		return startProp{kind: propFixed, size: 1}, true
	case inInt16, inUint16:
		return startProp{kind: propFixed, size: 2}, true
	case inInt32, inUint32, inHexInt32, inFloat, inBoolean:
		return startProp{kind: propFixed, size: 4}, true
	case inInt64, inUint64, inHexInt64, inDouble, inFiletime:
		return startProp{kind: propFixed, size: 8}, true
	case inGUID, inSystemtime:
		return startProp{kind: propFixed, size: 16}, true
	case inPointer:
		return startProp{kind: propPointer}, true
	case inUnicodeString:
		return startProp{kind: propUTF16Z}, true
	case inAnsiString:
		return startProp{kind: propAnsiZ}, true
	case inSID:
		return startProp{kind: propSID}, true
	}
	return startProp{}, false
}

func utf16Name(buf []byte, at int) (string, bool) {
	if at <= 0 || at >= len(buf) {
		return "", false
	}
	var u []uint16
	for i := at; i+1 < len(buf); i += 2 {
		c := binary.LittleEndian.Uint16(buf[i:])
		if c == 0 {
			return string(utf16.Decode(u)), true
		}
		u = append(u, c)
	}
	return "", false
}

// Ring slot sizes: an image path keeps at most maxImage UTF-16 units (longer is marked truncated,
// shown cut and never hashed); a SID is at most 68 bytes (15 sub-authorities).
const (
	maxImage = 2048
	maxSID   = 68
)

// startSlot is one program start in the ring: the five fields, nothing else.
type startSlot struct {
	pid       uint32
	session   uint32
	created   int64 // FILETIME, 100 ns since 1601
	sidLen    uint8
	pathLen   uint16
	truncated bool
	sid       [maxSID]byte
	path      [maxImage]uint16
}

var errMalformed = errors.New("activity: malformed process-start event")

// parseStart walks data with l and fills out. No allocation.
func parseStart(l *startLayout, data []byte, ptrSize int, out *startSlot) error {
	out.pathLen, out.truncated = 0, false
	have := 0
	at := 0
	for _, p := range l.props {
		var n int
		switch p.kind {
		case propFixed:
			n = p.size
		case propPointer:
			n = ptrSize
		case propSID:
			if len(data)-at < 8 {
				return errMalformed
			}
			n = 8 + 4*int(data[at+1])
			if data[at] != 1 || n > maxSID {
				return errMalformed
			}
		case propAnsiZ:
			i := at
			for i < len(data) && data[i] != 0 {
				i++
			}
			if i >= len(data) {
				return errMalformed
			}
			n = i - at + 1
		case propUTF16Z:
			i := at
			for i+1 < len(data) && (data[i] != 0 || data[i+1] != 0) {
				i += 2
			}
			if i+1 >= len(data) {
				return errMalformed // no terminator: cut short
			}
			n = i - at + 2
		}
		if n <= 0 || len(data)-at < n {
			return errMalformed
		}
		v := data[at : at+n]
		switch p.role {
		case rolePID:
			out.pid = binary.LittleEndian.Uint32(v)
			have++
		case roleSession:
			out.session = binary.LittleEndian.Uint32(v)
			have++
		case roleCreateTime:
			out.created = int64(binary.LittleEndian.Uint64(v))
			have++
		case roleImage:
			units := (n - 2) / 2
			if units == 0 {
				return errMalformed
			}
			if units > maxImage {
				units, out.truncated = maxImage, true
			}
			for k := 0; k < units; k++ {
				out.path[k] = binary.LittleEndian.Uint16(v[2*k:])
			}
			out.pathLen = uint16(units)
			have++
		}
		at += n
	}
	if have != 4 {
		return errMalformed
	}
	return nil
}

// sidString formats a binary SID ("S-1-5-21-…").
func sidString(b []byte) (string, error) {
	if len(b) < 8 || b[0] != 1 || len(b) != 8+4*int(b[1]) {
		return "", errMalformed
	}
	var auth uint64
	for _, c := range b[2:8] {
		auth = auth<<8 | uint64(c)
	}
	var sb strings.Builder
	sb.WriteString("S-1-")
	if auth >= 1<<32 {
		fmt.Fprintf(&sb, "0x%012X", auth)
	} else {
		sb.WriteString(strconv.FormatUint(auth, 10))
	}
	for i := 0; i < int(b[1]); i++ {
		sb.WriteByte('-')
		sb.WriteString(strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[8+4*i:])), 10))
	}
	return sb.String(), nil
}

// eventInfoOf reads the system's description of an event (TRACE_EVENT_INFO). Set on Windows;
// nil elsewhere, where only the built-in layouts are known.
var eventInfoOf func(rec *eventRecord) ([]byte, error)

// startConsumer is what the trace callback runs, on the trace's one thread. It filters, reads
// the five fields into a scratch slot and copies it into the ring. No I/O, no allocation, except
// once per event version to learn its layout.
type startConsumer struct {
	ring     *startRing
	layouts  [256]*startLayout // by event version; the trace thread only
	scratch  startSlot
	unparsed atomic.Int64 // events that could not be read (counted as lost)
}

func newStartConsumer(r *startRing) *startConsumer { return &startConsumer{ring: r} }

// onRecord takes one EVENT_RECORD. Only ProcessStart from Kernel-Process is read.
func (c *startConsumer) onRecord(rec *eventRecord) {
	h := &rec.EventHeader
	if h.ProviderID != kernelProcessProvider || h.EventDescriptor.ID != eventProcessStart {
		return
	}
	v := h.EventDescriptor.Version
	l := c.layouts[v]
	if l == nil {
		l = c.learn(rec, v)
	}
	if l.bad {
		c.unparsed.Add(1)
		return
	}
	ptr := 8
	if h.Flags&headerFlag32Bit != 0 {
		ptr = 4
	}
	var data []byte
	if rec.UserData != nil && rec.UserDataLength > 0 {
		data = unsafe.Slice((*byte)(rec.UserData), int(rec.UserDataLength))
	}
	s := &c.scratch
	if err := parseStart(l, data, ptr, s); err != nil {
		c.unparsed.Add(1)
		return
	}
	if s.session == 0 {
		return // session 0 is services, never a person (design §1.2)
	}
	sid := extendedSID(rec)
	if len(sid) < 8 || len(sid) > maxSID {
		c.unparsed.Add(1)
		return
	}
	s.sidLen = uint8(copy(s.sid[:], sid))
	c.ring.push(s)
}

// learn reads the layout of event version v once: the system's description first, then the
// built-in layout. A version neither knows is marked bad and logged once.
func (c *startConsumer) learn(rec *eventRecord, v uint8) *startLayout {
	var l *startLayout
	var why error = errLayout
	if eventInfoOf != nil {
		if buf, err := eventInfoOf(rec); err == nil {
			l, why = layoutFromEventInfo(buf)
		} else {
			why = err
		}
	}
	if l == nil {
		if b := builtinLayouts[v]; b != nil {
			l = b
		} else {
			l = &startLayout{bad: true}
			log.Printf("swg-agent activity: process-start event version %d cannot be read (%v); its program starts are counted as lost", v, why)
		}
	}
	c.layouts[v] = l
	return l
}

// extendedSID is the SID the session's SID option attached to the event, or nil.
func extendedSID(rec *eventRecord) []byte {
	if rec.ExtendedData == nil || rec.ExtendedDataCount == 0 {
		return nil
	}
	items := unsafe.Slice((*extendedItem)(rec.ExtendedData), int(rec.ExtendedDataCount))
	for i := range items {
		if items[i].ExtType == extTypeSID && items[i].DataPtr != nil && items[i].DataSize > 0 {
			return unsafe.Slice((*byte)(items[i].DataPtr), int(items[i].DataSize))
		}
	}
	return nil
}
