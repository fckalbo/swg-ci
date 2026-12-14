package ca

import (
	"runtime"
	"strings"
)

// LabTestRootCN is the leftover lab CA that must leave Local Machine Root.
// Never treat any other subject as removable.
const LabTestRootCN = "Browser GUI Test CA"

// SHA-1 thumbprints of that leftover lab CA only (certutil -delstore form).
var knownLabTestRootSHA1 = map[string]struct{}{
	"FCB7709597E28CC00DACCFD76F8F98C034133ACE": {},
}

func NormalizeThumbprint(s string) string {
	s = strings.ToUpper(s)
	var b strings.Builder
	for _, r := range s {
		if (r >= '0' && r <= '9') || (r >= 'A' && r <= 'F') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// IsKnownLabTestRoot is true only for the leftover Browser GUI Test CA.
// Unknown roots must never match.
func IsKnownLabTestRoot(subject, sha1Thumb string) bool {
	if strings.Contains(subject, LabTestRootCN) {
		return true
	}
	thumb := NormalizeThumbprint(sha1Thumb)
	if thumb == "" {
		return false
	}
	_, ok := knownLabTestRootSHA1[thumb]
	return ok
}

// RemoveKnownLabTestRoots deletes only the leftover lab test CA from Windows
// Root stores. It never enumerates or prunes unknown roots.
func RemoveKnownLabTestRoots() error {
	if runtime.GOOS != "windows" {
		return nil
	}
	return removeKnownLabTestRootsWindows()
}
