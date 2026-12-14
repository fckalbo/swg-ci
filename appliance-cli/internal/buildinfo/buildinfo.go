// Package buildinfo carries the release version stamped into the binaries.
//
// The image build sets it with
//
//	go build -ldflags "-X github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/buildinfo.Version=$VERSION"
//
// (scripts/productization/image/build-qcow2.sh, stage_amastan_payload). A plain
// `go build` leaves it empty, and callers fall back to the version the image
// build records in /etc/amastan/image-policy (amastan_version=...).
package buildinfo

import (
	"bufio"
	"bytes"
	"strings"
)

// Version is set at link time; empty in development builds.
var Version = ""

// ImagePolicyPath is written by packaging/image/scripts/01-install-amastan-host.sh.
const ImagePolicyPath = "/etc/amastan/image-policy"

// VersionFromImagePolicy returns amastan_version from an image-policy file body,
// or "" when it is missing or "unknown".
func VersionFromImagePolicy(body []byte) string {
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.TrimSpace(k) != "amastan_version" {
			continue
		}
		v = strings.TrimSpace(v)
		if v == "" || v == "unknown" {
			return ""
		}
		return v
	}
	return ""
}
