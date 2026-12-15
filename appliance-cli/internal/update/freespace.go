package update

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// PrecheckFreeSpace reads size_bytes from manifest (if readable) or refuses when
// free bytes are below reserve alone. Does not verify signature. Must run before
// any copy under the update root.
func PrecheckFreeSpace(bundleDir string, deps Deps) error {
	return precheckFreeSpace(bundleDir, deps)
}

func precheckFreeSpace(bundleDir string, deps Deps) error {
	if deps.FreeBytes == nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: "update: free-space probe not configured"}
	}
	free, err := deps.FreeBytes("/")
	if err != nil {
		return &RefuseError{Key: "update.refuseHealth", Msg: fmt.Sprintf("update: disk probe failed: %v", err)}
	}
	size := int64(0)
	raw, err := os.ReadFile(filepath.Join(bundleDir, "manifest.json"))
	if err == nil {
		var partial struct {
			SizeBytes int64 `json:"size_bytes"`
		}
		if json.Unmarshal(raw, &partial) == nil {
			size = partial.SizeBytes
		}
	}
	need := uint64(size) + uint64(size) + DiskReserveBytes
	if free < need {
		return &RefuseError{
			Key: "update.refuseHealth",
			Msg: fmt.Sprintf("update: insufficient free space: have %d need %d", free, need),
		}
	}
	return nil
}
