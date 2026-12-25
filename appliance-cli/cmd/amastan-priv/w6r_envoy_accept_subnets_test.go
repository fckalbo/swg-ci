package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// W6R-ENVOY round 2: `amastan-priv runtime-set AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS=<list>` writes the value to
// /etc/amastan/runtime.env, where amastan-stack-up reads it the way this test does (bash `source` under
// set -euo pipefail, packaging/image/files/amastan-stack-up:20); amastan-stack.service also has the file as its
// EnvironmentFile, so compose interpolates it into the Envoy services. A refused value never reaches the file.

const envoyAcceptKey = "AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS"

func sourcedEnvoyAccept(t *testing.T, envPath string) string {
	t.Helper()
	sh := exec.Command("bash", "-c", `set -euo pipefail; source "$1"; printf '%s' "${`+envoyAcceptKey+`-<unset>}"`, "_", envPath)
	out, err := sh.CombinedOutput()
	if err != nil {
		body, _ := os.ReadFile(envPath)
		t.Fatalf("source runtime.env: %v: %s\n%s", err, out, body)
	}
	return string(out)
}

func TestRuntimeSetEnvoyAcceptSubnetsReachesRuntimeEnv(t *testing.T) {
	restoreEnvAfterRun(t)
	root := livePrivTestRoot(t)
	envPath := filepath.Join(root, "etc/amastan/runtime.env")
	const value = "192.168.16.0/20,10.5.0.0/16"
	if code := run([]string{"runtime-set", envoyAcceptKey + "=" + value}); code != 0 {
		t.Fatalf("runtime-set %s=%s: code=%d", envoyAcceptKey, value, code)
	}
	if got := sourcedEnvoyAccept(t, envPath); got != value {
		t.Fatalf("runtime.env gives %q, want %q", got, value)
	}

	// Refused before anything is written: the file stays byte for byte.
	before, err := os.ReadFile(envPath)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"192.168.16.1/20", "0.0.0.0/0", " ", "192.168.16.0/20,", "10.9.0.0/16, 192.168.16.0/20"} {
		if code := run([]string{"runtime-set", envoyAcceptKey + "=" + bad}); code == 0 {
			t.Errorf("runtime-set %s=%q must be refused", envoyAcceptKey, bad)
		}
		after, err := os.ReadFile(envPath)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(before, after) {
			t.Fatalf("refused %q changed runtime.env:\n%s", bad, after)
		}
	}

	// An empty value clears it (accepts nothing).
	if code := run([]string{"runtime-set", envoyAcceptKey + "="}); code != 0 {
		t.Fatalf("runtime-set %s= (clear): code=%d", envoyAcceptKey, code)
	}
	if got := sourcedEnvoyAccept(t, envPath); got != "" {
		t.Fatalf("after clearing, runtime.env gives %q", got)
	}
}
