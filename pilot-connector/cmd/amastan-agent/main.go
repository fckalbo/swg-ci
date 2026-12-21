//go:build linux

// amastan-agent is the Linux agent (W7-LINUX): enroll, run (systemd service), status, uninstall.
package main

import (
	"os"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/linuxagent"
)

func main() {
	os.Exit(linuxagent.Main(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}
