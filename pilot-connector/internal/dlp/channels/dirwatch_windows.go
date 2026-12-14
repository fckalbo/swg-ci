//go:build windows

package channels

import (
	"context"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procReadDirectoryChangesW = kernel32.NewProc("ReadDirectoryChangesW")
	procCreateFileW           = kernel32.NewProc("CreateFileW")
)

const (
	fileListDirectory          = 0x0001
	fileShareRead              = 0x00000001
	fileShareWrite             = 0x00000002
	fileShareDelete            = 0x00000004
	openExisting               = 3
	fileFlagBackupSemantics    = 0x02000000
	fileFlagOverlapped         = 0x40000000
	fileNotifyChangeFileName   = 0x00000001
	fileNotifyChangeDirName    = 0x00000002
	fileNotifyChangeAttributes = 0x00000004
	fileNotifyChangeSize       = 0x00000008
	fileNotifyChangeLastWrite  = 0x00000010
	fileActionAdded            = 1
	fileActionModified         = 3
	fileActionRenamedNewName   = 5
)

// watchReadDirectoryChanges invokes onFile(path, action) for creates/writes under root.
func watchReadDirectoryChanges(ctx context.Context, root string, onFile func(path, action string)) error {
	pathPtr, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return err
	}
	handle, _, callErr := procCreateFileW.Call(
		uintptr(unsafe.Pointer(pathPtr)),
		fileListDirectory,
		fileShareRead|fileShareWrite|fileShareDelete,
		0,
		openExisting,
		fileFlagBackupSemantics|fileFlagOverlapped,
		0,
	)
	if handle == uintptr(windows.InvalidHandle) || handle == 0 {
		return callErr
	}
	h := windows.Handle(handle)
	defer windows.CloseHandle(h)

	buf := make([]byte, 64*1024)
	var overlapped windows.Overlapped
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	overlapped.HEvent = event

	go func() {
		<-ctx.Done()
		_ = windows.CancelIoEx(h, &overlapped)
	}()

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		_ = windows.ResetEvent(event)
		r1, _, err := procReadDirectoryChangesW.Call(
			uintptr(h),
			uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)),
			1, // watch subtree
			fileNotifyChangeFileName|fileNotifyChangeDirName|fileNotifyChangeSize|fileNotifyChangeLastWrite|fileNotifyChangeAttributes,
			0,
			uintptr(unsafe.Pointer(&overlapped)),
			0,
		)
		if r1 == 0 && err != windows.ERROR_IO_PENDING && err != syscall.Errno(0) {
			return err
		}
		_, waitErr := windows.WaitForSingleObject(event, windows.INFINITE)
		if waitErr != nil {
			return waitErr
		}
		var bytesReturned uint32
		if err := windows.GetOverlappedResult(h, &overlapped, &bytesReturned, false); err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
				return err
			}
		}
		if bytesReturned == 0 {
			continue
		}
		offset := uint32(0)
		for {
			if offset+12 > bytesReturned {
				break
			}
			next := *(*uint32)(unsafe.Pointer(&buf[offset]))
			action := *(*uint32)(unsafe.Pointer(&buf[offset+4]))
			nameLen := *(*uint32)(unsafe.Pointer(&buf[offset+8]))
			nameBytes := buf[offset+12 : offset+12+nameLen]
			name := windows.UTF16ToString((*[1 << 20]uint16)(unsafe.Pointer(&nameBytes[0]))[:nameLen/2])
			full := filepath.Join(root, name)
			act := "write"
			switch action {
			case fileActionAdded, fileActionRenamedNewName:
				act = "write"
			case fileActionModified:
				act = "write"
			default:
				act = "open"
			}
			onFile(full, act)
			if next == 0 {
				break
			}
			offset += next
		}
	}
}
