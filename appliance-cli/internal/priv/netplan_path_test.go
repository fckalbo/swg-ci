//go:build amastan_priv_testpaths

package priv

import "regexp"

var pathRe = regexp.MustCompile(`^(/etc/netplan/[a-zA-Z0-9._-]+\.yaml|/tmp/amastan-test/[a-zA-Z0-9._/-]+\.yaml)$`)
