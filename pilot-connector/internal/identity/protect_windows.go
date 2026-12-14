//go:build windows

package identity

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CRYPTPROTECT_LOCAL_MACHINE allows SYSTEM service and interactive admin helpers
// to unprotect the same blob (required for Session-0 owned state).
const cryptprotectLocalMachine uint32 = 0x4

func platformProtectors() (protect func([]byte) ([]byte, error), unprotect func([]byte) ([]byte, error)) {
	return dpapiProtect, dpapiUnprotect
}

func dpapiProtect(plain []byte) ([]byte, error) {
	if len(plain) == 0 {
		return nil, nil
	}
	in := windows.DataBlob{
		Size: uint32(len(plain)),
		Data: &plain[0],
	}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, cryptprotectLocalMachine, &out); err != nil {
		return nil, fmt.Errorf("CryptProtectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	buf := unsafe.Slice(out.Data, out.Size)
	cp := make([]byte, len(buf))
	copy(cp, buf)
	return cp, nil
}

func dpapiUnprotect(blob []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, nil
	}
	in := windows.DataBlob{
		Size: uint32(len(blob)),
		Data: &blob[0],
	}
	var out windows.DataBlob
	// Try machine scope first, then user scope (legacy enrollments).
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, cryptprotectLocalMachine, &out); err != nil {
		if err2 := windows.CryptUnprotectData(&in, nil, nil, 0, nil, 0, &out); err2 != nil {
			return nil, fmt.Errorf("CryptUnprotectData: %w", err)
		}
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	buf := unsafe.Slice(out.Data, out.Size)
	cp := make([]byte, len(buf))
	copy(cp, buf)
	return cp, nil
}
