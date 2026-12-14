package diskencrypt

import (
	"bufio"
	"bytes"
	_ "embed"
	"strings"
)

//go:embed amastan-test-env-vars.list
var embeddedTestEnvList string

// TestGatedEnvVars is the allowlist embedded from appliance-cli/amastan-test-env-vars.list.
func TestGatedEnvVars() []string {
	return parseEnvList(embeddedTestEnvList)
}

func parseEnvList(body string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(body))
	for sc.Scan() {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		out = append(out, line)
	}
	return out
}

// EmbeddedTestEnvListBytes returns the raw list file for drift checks in tests.
func EmbeddedTestEnvListBytes() []byte {
	return bytes.TrimSpace([]byte(embeddedTestEnvList))
}
