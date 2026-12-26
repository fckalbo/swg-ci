//go:build windows

package activity

import (
	"errors"
	"runtime"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The trace API of the program-start source (W7 AS-5). This is the only file in the module that
// calls it (guard_test.go, TestETWStartsOnlyThroughTheGate); the session itself is described and
// sequenced in etwabi.go and progstart.go, so the tests check it on any OS.

var (
	modAdvapi32 = windows.NewLazySystemDLL("advapi32.dll")
	modTdh      = windows.NewLazySystemDLL("tdh.dll")

	procStartTraceW            = modAdvapi32.NewProc("StartTraceW")
	procControlTraceW          = modAdvapi32.NewProc("ControlTraceW")
	procEnableTraceEx2         = modAdvapi32.NewProc("EnableTraceEx2")
	procOpenTraceW             = modAdvapi32.NewProc("OpenTraceW")
	procProcessTrace           = modAdvapi32.NewProc("ProcessTrace")
	procCloseTrace             = modAdvapi32.NewProc("CloseTrace")
	procTdhGetEventInformation = modTdh.NewProc("TdhGetEventInformation")
)

const (
	errorInsufficientBuffer  = 122
	errorAlreadyExists       = 183
	errorCancelled           = 1223
	errorWMIInstanceNotFound = 4201
	errorCtxClosePending     = 7007
	// invalidProcessTraceHandle is INVALID_PROCESSTRACE_HANDLE on a 64-bit process.
	invalidProcessTraceHandle = ^uint64(0)
	maxEventInfo              = 1 << 20
)

// NewProgramStartSource is the Windows program-start source. The app adds it to the sensor's
// Sources; the sensor starts it only while an enabled session waits for or has acked the notice.
func NewProgramStartSource(opts ProgramStartOptions) (Source, error) {
	p := newProgramStartSource(&etwBackend{api: winTrace{}}, winEnrich{}, opts)
	p.lowPriority = backgroundThread
	return p, nil
}

func init() { eventInfoOf = tdhEventInfo }

// activeConsumer receives the callback's events: there is one session, so one consumer.
var activeConsumer atomic.Pointer[startConsumer]

// eventCallback is the EventRecordCallback, made at the first open and kept (callbacks are never
// freed). It hands the record to the consumer and returns: no I/O, no allocation.
var (
	eventCallbackOnce sync.Once
	eventCallback     uintptr
)

func recordCallback() uintptr {
	eventCallbackOnce.Do(func() {
		eventCallback = windows.NewCallback(func(rec *eventRecord) uintptr {
			if c := activeConsumer.Load(); c != nil && rec != nil {
				c.onRecord(rec)
			}
			return 0
		})
	})
	return eventCallback
}

type winTrace struct{}

func traceErr(r uintptr) error {
	switch r {
	case 0:
		return nil
	case errorWMIInstanceNotFound:
		return errSessionNotFound
	case errorAlreadyExists:
		return errSessionExists
	}
	return windows.Errno(r)
}

func (winTrace) startSession(name string, sp *sessionProps) (uint64, error) {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return 0, err
	}
	var h uint64
	r, _, _ := procStartTraceW.Call(uintptr(unsafe.Pointer(&h)), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&sp.P)))
	return h, traceErr(r)
}

func (winTrace) controlSession(h uint64, name string, sp *sessionProps, code uint32) error {
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return err
	}
	r, _, _ := procControlTraceW.Call(uintptr(h), uintptr(unsafe.Pointer(n)), uintptr(unsafe.Pointer(&sp.P)), uintptr(code))
	return traceErr(r)
}

func (winTrace) enableProvider(h uint64, e *providerEnable) error {
	r, _, _ := procEnableTraceEx2.Call(uintptr(h), uintptr(unsafe.Pointer(&e.Provider)), controlEnableProvider,
		uintptr(e.Level), uintptr(e.Any), uintptr(e.All), 0, uintptr(unsafe.Pointer(&e.Params)))
	return traceErr(r)
}

func (winTrace) openConsumer(lf *traceLogfile, c *startConsumer) (uint64, error) {
	lf.EventCallback = recordCallback()
	activeConsumer.Store(c)
	r, _, e := procOpenTraceW.Call(uintptr(unsafe.Pointer(lf)))
	if uint64(r) == invalidProcessTraceHandle {
		activeConsumer.Store(nil)
		if errno, ok := e.(windows.Errno); ok && errno != 0 {
			return 0, errno
		}
		return 0, errors.New("activity: the trace session could not be opened")
	}
	return uint64(r), nil
}

// consumeEvents blocks on this goroutine's thread, where the callback runs, until the session
// stops or the consumer is closed.
func (winTrace) consumeEvents(h uint64) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	r, _, _ := procProcessTrace.Call(uintptr(unsafe.Pointer(&h)), 1, 0, 0)
	if r == 0 || r == errorCancelled {
		return nil
	}
	return windows.Errno(r)
}

func (winTrace) closeConsumer(h uint64) error {
	defer activeConsumer.Store(nil)
	r, _, _ := procCloseTrace.Call(uintptr(h))
	if r == 0 || r == errorCtxClosePending {
		return nil
	}
	return windows.Errno(r)
}

// tdhEventInfo reads the system's TRACE_EVENT_INFO for an event (once per event version).
func tdhEventInfo(rec *eventRecord) ([]byte, error) {
	var size uint32
	r, _, _ := procTdhGetEventInformation.Call(uintptr(unsafe.Pointer(rec)), 0, 0, 0, uintptr(unsafe.Pointer(&size)))
	if r != errorInsufficientBuffer {
		if r == 0 {
			return nil, errLayout
		}
		return nil, windows.Errno(r)
	}
	if size < teiHeaderSize || size > maxEventInfo {
		return nil, errLayout
	}
	buf := make([]byte, size)
	r, _, _ = procTdhGetEventInformation.Call(uintptr(unsafe.Pointer(rec)), 0, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if r != 0 {
		return nil, windows.Errno(r)
	}
	return buf[:size], nil
}
