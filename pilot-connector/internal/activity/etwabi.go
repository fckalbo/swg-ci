package activity

import (
	"errors"
	"unicode/utf16"
	"unsafe"
)

// The trace session of the program-start source (design §3.1), as plain Go: the session name,
// the one provider and keyword, the buffers, and the Windows structures that carry them. They are
// portable so the tests check them on any OS; the calls that take them are all in etw_windows.go
// (the only file the ETW source guard allows), behind etwCalls.
//
// Layouts are the amd64 ones (the agent ships amd64 only); a test checks every size.

// SessionName is the real-time trace session the sensor owns. One per PC; a session left behind
// by a crashed service is stopped by this name before a new one starts.
const SessionName = "Amastan-Activity"

// etwGUID is a Windows GUID.
type etwGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// kernelProcessProvider is Microsoft-Windows-Kernel-Process {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}.
var kernelProcessProvider = etwGUID{0x22FB2CD6, 0x0E7B, 0x422B, [8]byte{0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16}}

const (
	// keywordProcess is WINEVENT_KEYWORD_PROCESS: process start and stop only. No thread (0x20)
	// or image-load (0x40) keyword is ever enabled.
	keywordProcess = 0x10
	// enablePropertySID is EVENT_ENABLE_PROPERTY_SID: each event carries the user SID.
	enablePropertySID = 0x1
	levelInformation  = 4 // TRACE_LEVEL_INFORMATION

	eventProcessStart = 1 // event id 1, ProcessStart

	// Buffers (design §3.11): 16 × 64 KiB, kernel memory, real time only.
	etwBufferKiB = 64
	etwBuffers   = 16
	etwFlushSecs = 1

	logFileModeRealTime   = 0x00000100 // EVENT_TRACE_REAL_TIME_MODE: no .etl file
	wnodeFlagTracedGUID   = 0x00020000
	clientContextQPC      = 1
	traceModeRealTime     = 0x00000100 // PROCESS_TRACE_MODE_REAL_TIME
	traceModeEventRecord  = 0x10000000 // PROCESS_TRACE_MODE_EVENT_RECORD
	controlQuery          = 0          // EVENT_TRACE_CONTROL_QUERY
	controlStop           = 1          // EVENT_TRACE_CONTROL_STOP
	controlEnableProvider = 1          // EVENT_CONTROL_CODE_ENABLE_PROVIDER
	enableParamsVersion2  = 2

	headerFlag32Bit = 0x0020 // EVENT_HEADER_FLAG_32_BIT_HEADER
	extTypeSID      = 0x0002 // EVENT_HEADER_EXT_TYPE_SID
)

// errSessionNotFound: there is no session of that name (ERROR_WMI_INSTANCE_NOT_FOUND).
var errSessionNotFound = errors.New("activity: no trace session of that name")

// errSessionExists: a session of that name already runs (ERROR_ALREADY_EXISTS).
var errSessionExists = errors.New("activity: a trace session of that name already runs")

type wnodeHeader struct {
	BufferSize        uint32
	ProviderID        uint32
	HistoricalContext uint64
	TimeStamp         int64
	GUID              etwGUID
	ClientContext     uint32
	Flags             uint32
}

// eventTraceProperties is EVENT_TRACE_PROPERTIES (120 bytes on amd64).
type eventTraceProperties struct {
	Wnode               wnodeHeader
	BufferSize          uint32 // KiB
	MinimumBuffers      uint32
	MaximumBuffers      uint32
	MaximumFileSize     uint32
	LogFileMode         uint32
	FlushTimer          uint32
	EnableFlags         uint32
	AgeLimit            int32
	NumberOfBuffers     uint32
	FreeBuffers         uint32
	EventsLost          uint32
	BuffersWritten      uint32
	LogBuffersLost      uint32
	RealTimeBuffersLost uint32
	LoggerThreadID      uintptr
	LogFileNameOffset   uint32
	LoggerNameOffset    uint32
}

// sessionProps is the properties block with room behind it for the names the system writes back.
type sessionProps struct {
	P       eventTraceProperties
	Name    [1024]uint16
	LogFile [1024]uint16
}

// startProps: the session to start. Real time only (LogFileNameOffset 0: no file on disk), 16
// buffers of 64 KiB, QPC clock, flushed every second. No kernel flags (EnableFlags 0).
func startProps() *sessionProps {
	sp := &sessionProps{}
	sp.P.Wnode.BufferSize = uint32(unsafe.Sizeof(*sp))
	sp.P.Wnode.Flags = wnodeFlagTracedGUID
	sp.P.Wnode.ClientContext = clientContextQPC
	sp.P.BufferSize = etwBufferKiB
	sp.P.MinimumBuffers = etwBuffers
	sp.P.MaximumBuffers = etwBuffers
	sp.P.LogFileMode = logFileModeRealTime
	sp.P.FlushTimer = etwFlushSecs
	sp.P.LoggerNameOffset = uint32(unsafe.Offsetof(sp.Name))
	return sp
}

// controlProps: a block to query or stop a session by name; the system writes both names back.
func controlProps() *sessionProps {
	sp := &sessionProps{}
	sp.P.Wnode.BufferSize = uint32(unsafe.Sizeof(*sp))
	sp.P.LoggerNameOffset = uint32(unsafe.Offsetof(sp.Name))
	sp.P.LogFileNameOffset = uint32(unsafe.Offsetof(sp.LogFile))
	return sp
}

// lost is what the session says it lost: events, and real-time buffers (each counted as one event,
// so the figure is a lower bound).
func (sp *sessionProps) lost() uint64 {
	return uint64(sp.P.EventsLost) + uint64(sp.P.RealTimeBuffersLost)
}

// enableParams is ENABLE_TRACE_PARAMETERS (48 bytes on amd64). No filter.
type enableParams struct {
	Version          uint32
	EnableProperty   uint32
	ControlFlags     uint32
	SourceID         etwGUID
	EnableFilterDesc unsafe.Pointer
	FilterDescCount  uint32
}

// providerEnable is what the source enables: one provider, the process keyword, the SID option.
type providerEnable struct {
	Provider etwGUID
	Level    uint8
	Any, All uint64
	Params   enableParams
}

func processStartEnable() providerEnable {
	return providerEnable{
		Provider: kernelProcessProvider,
		Level:    levelInformation,
		Any:      keywordProcess,
		All:      0,
		Params:   enableParams{Version: enableParamsVersion2, EnableProperty: enablePropertySID},
	}
}

type eventTraceHeader struct {
	Size          uint16
	FieldTypeFlag uint16
	Version       uint32
	ThreadID      uint32
	ProcessID     uint32
	TimeStamp     int64
	GUID          etwGUID
	ProcessorTime uint64
}

type eventTrace struct {
	Header           eventTraceHeader
	InstanceID       uint32
	ParentInstanceID uint32
	ParentGUID       etwGUID
	MofData          unsafe.Pointer
	MofLength        uint32
	ClientContext    uint32
}

type timeZoneInformation struct {
	Bias         int32
	StandardName [32]uint16
	StandardDate [8]uint16
	StandardBias int32
	DaylightName [32]uint16
	DaylightDate [8]uint16
	DaylightBias int32
}

type traceLogfileHeader struct {
	BufferSize         uint32
	Version            uint32
	ProviderVersion    uint32
	NumberOfProcessors uint32
	EndTime            int64
	TimerResolution    uint32
	MaximumFileSize    uint32
	LogFileMode        uint32
	BuffersWritten     uint32
	LogInstanceGUID    etwGUID
	LoggerName         unsafe.Pointer
	LogFileName        unsafe.Pointer
	TimeZone           timeZoneInformation
	BootTime           int64
	PerfFreq           int64
	StartTime          int64
	ReservedFlags      uint32
	BuffersLost        uint32
}

// traceLogfile is EVENT_TRACE_LOGFILEW (448 bytes on amd64).
type traceLogfile struct {
	LogFileName    *uint16
	LoggerName     *uint16
	CurrentTime    int64
	BuffersRead    uint32
	TraceMode      uint32 // the LogFileMode / process-trace-mode union
	CurrentEvent   eventTrace
	LogfileHeader  traceLogfileHeader
	BufferCallback uintptr
	BufferSize     uint32
	Filled         uint32
	EventsLost     uint32
	EventCallback  uintptr // EventRecordCallback with traceModeEventRecord
	IsKernelTrace  uint32
	Context        unsafe.Pointer
}

// consumerLogfile: read the named session in real time, one EVENT_RECORD per callback. No file.
func consumerLogfile(name string, callback uintptr) *traceLogfile {
	return &traceLogfile{
		LoggerName:    utf16z(name),
		TraceMode:     traceModeRealTime | traceModeEventRecord,
		EventCallback: callback,
	}
}

type eventDescriptor struct {
	ID      uint16
	Version uint8
	Channel uint8
	Level   uint8
	Opcode  uint8
	Task    uint16
	Keyword uint64
}

type eventHeader struct {
	Size            uint16
	HeaderType      uint16
	Flags           uint16
	EventProperty   uint16
	ThreadID        uint32
	ProcessID       uint32
	TimeStamp       int64
	ProviderID      etwGUID
	EventDescriptor eventDescriptor
	ProcessorTime   uint64
	ActivityID      etwGUID
}

// eventRecord is EVENT_RECORD (112 bytes on amd64), as the trace callback receives it.
type eventRecord struct {
	EventHeader       eventHeader
	BufferContext     [4]byte
	ExtendedDataCount uint16
	UserDataLength    uint16
	ExtendedData      unsafe.Pointer // *[ExtendedDataCount]extendedItem
	UserData          unsafe.Pointer
	UserContext       unsafe.Pointer
}

// extendedItem is EVENT_HEADER_EXTENDED_DATA_ITEM (16 bytes).
type extendedItem struct {
	Reserved1 uint16
	ExtType   uint16
	Linkage   uint16
	DataSize  uint16
	DataPtr   unsafe.Pointer
}

func utf16z(s string) *uint16 {
	u := append(utf16.Encode([]rune(s)), 0)
	return &u[0]
}
