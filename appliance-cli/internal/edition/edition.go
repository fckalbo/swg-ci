// Package edition reads the product edition the release image is built for.
//
// The release build writes /etc/amastan/edition with exactly one line, "lite"
// or "community" (mode 0644). Development images have no such file: then every
// pack stays selectable in Setup.
package edition

import (
	"os"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// Edition is the product edition baked into the image.
type Edition string

const (
	Lite      Edition = "lite"
	Community Edition = "community"
)

// Path is where the release build records the edition.
const Path = "/etc/amastan/edition"

// FilePath is Path, or AMASTAN_EDITION_FILE on a disposable test host.
func FilePath() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_EDITION_FILE"); ok && p != "" {
		return p
	}
	return Path
}

// Parse accepts exactly "lite" or "community", optionally followed by one newline.
func Parse(body []byte) (Edition, bool) {
	s := strings.TrimSuffix(strings.TrimSuffix(string(body), "\n"), "\r")
	switch Edition(s) {
	case Lite, Community:
		return Edition(s), true
	default:
		return "", false
	}
}

// ReadFile returns the edition in path. ok is false when the file is missing
// or does not hold a valid edition (Setup then behaves as on a development image).
func ReadFile(path string) (Edition, bool) {
	body, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	return Parse(body)
}

// Read returns the image edition (FilePath).
func Read() (Edition, bool) {
	return ReadFile(FilePath())
}
