//go:build windows

package channels

import (
	"context"
	"os"
	"time"
	"unsafe"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/dlp"
	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/domain"
	"golang.org/x/sys/windows"
)

var (
	winspool          = windows.NewLazySystemDLL("winspool.drv")
	procEnumJobsW     = winspool.NewProc("EnumJobsW")
	procOpenPrinterW  = winspool.NewProc("OpenPrinterW")
	procClosePrinter  = winspool.NewProc("ClosePrinter")
	procEnumPrintersW = winspool.NewProc("EnumPrintersW")
)

// PrintWatcher polls local printers for new jobs (Day-1 user-mode).
type PrintWatcher struct {
	OnEvent func(dlp.Event)
	seen    map[string]struct{}
}

func NewPrintWatcher(on func(dlp.Event)) *PrintWatcher {
	return &PrintWatcher{OnEvent: on, seen: map[string]struct{}{}}
}

func (w *PrintWatcher) Run(ctx context.Context) {
	ticker := time.NewTicker(3 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.poll()
		}
	}
}

func (w *PrintWatcher) poll() {
	printers := enumLocalPrinters()
	for _, name := range printers {
		jobs := enumJobs(name)
		for _, job := range jobs {
			key := name + "|" + job
			if _, ok := w.seen[key]; ok {
				continue
			}
			w.seen[key] = struct{}{}
			if w.OnEvent != nil {
				w.OnEvent(dlp.Event{
					CorrelationID: dlp.NewCorrelationID(),
					Path:          job,
					FileName:      job,
					DestClass:     domain.DestPrint,
					DestLabel:     name,
					Action:        "open",
					OccurredAt:    time.Now().UTC().Format(time.RFC3339),
					LocalUser:     os.Getenv("USERNAME"),
				})
			}
		}
	}
}

func enumLocalPrinters() []string {
	const level = 4
	const flags = 2 // PRINTER_ENUM_LOCAL
	var needed, returned uint32
	procEnumPrintersW.Call(flags, 0, level, 0, 0, uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)))
	if needed == 0 {
		return nil
	}
	buf := make([]byte, needed)
	r, _, _ := procEnumPrintersW.Call(flags, 0, level, uintptr(unsafe.Pointer(&buf[0])), uintptr(needed), uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)))
	if r == 0 || returned == 0 {
		return nil
	}
	// PRINTER_INFO_4: pPrinterName, pServerName, Attributes
	type printerInfo4 struct {
		PrinterName *uint16
		ServerName  *uint16
		Attributes  uint32
	}
	infos := unsafe.Slice((*printerInfo4)(unsafe.Pointer(&buf[0])), int(returned))
	out := make([]string, 0, len(infos))
	for _, pi := range infos {
		if pi.PrinterName != nil {
			out = append(out, windows.UTF16PtrToString(pi.PrinterName))
		}
	}
	return out
}

func enumJobs(printer string) []string {
	pName, err := windows.UTF16PtrFromString(printer)
	if err != nil {
		return nil
	}
	var handle windows.Handle
	r, _, _ := procOpenPrinterW.Call(uintptr(unsafe.Pointer(pName)), uintptr(unsafe.Pointer(&handle)), 0)
	if r == 0 {
		return nil
	}
	defer procClosePrinter.Call(uintptr(handle))

	var needed, returned uint32
	procEnumJobsW.Call(uintptr(handle), 0, 0xffff, 1, 0, 0, uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)))
	if needed == 0 {
		return nil
	}
	buf := make([]byte, needed)
	r, _, _ = procEnumJobsW.Call(uintptr(handle), 0, 0xffff, 1, uintptr(unsafe.Pointer(&buf[0])), uintptr(needed), uintptr(unsafe.Pointer(&needed)), uintptr(unsafe.Pointer(&returned)))
	if r == 0 || returned == 0 {
		return nil
	}
	type jobInfo1 struct {
		JobId        uint32
		PrinterName  *uint16
		MachineName  *uint16
		UserName     *uint16
		Document     *uint16
		Datatype     *uint16
		Status       *uint16
		StatusCode   uint32
		Priority     uint32
		Position     uint32
		TotalPages   uint32
		PagesPrinted uint32
		Submitted    windows.Filetime
	}
	jobs := unsafe.Slice((*jobInfo1)(unsafe.Pointer(&buf[0])), int(returned))
	out := make([]string, 0, len(jobs))
	for _, j := range jobs {
		doc := "print-job"
		if j.Document != nil {
			doc = windows.UTF16PtrToString(j.Document)
		}
		out = append(out, doc)
	}
	return out
}
