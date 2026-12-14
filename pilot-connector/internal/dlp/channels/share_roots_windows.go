//go:build windows

package channels

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

const driveRemote = 4

func networkRoots() []string {
	mask := uint32(0)
	if r, _, _ := procGetLogicalDrives.Call(); r != 0 {
		mask = uint32(r)
	}
	var roots []string
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		p, err := windows.UTF16PtrFromString(root)
		if err != nil {
			continue
		}
		r, _, _ := procGetDriveTypeW.Call(uintptr(unsafe.Pointer(p)))
		if uint32(r) == driveRemote {
			roots = append(roots, root)
		}
	}
	return roots
}
