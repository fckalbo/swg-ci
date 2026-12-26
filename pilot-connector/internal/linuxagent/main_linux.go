//go:build linux

// Package linuxagent is the Linux agent command, amastan-agent (W7-LINUX L1): enroll, run (the
// systemd unit's ExecStart), status and uninstall (the package's prerm). It wires the shared agent
// (internal/app) as the Windows service and CLI do; nothing here is built for Windows.
package linuxagent

import (
	"fmt"
	"io"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/session"
)

const usageText = `Usage: amastan-agent <command> [options]

Commands:
  enroll --server http://<data address>:8010 --code-file FILE [--bundle DIR]
         Enrol this PC. FILE holds the one-time code (mode 600); "--code-file -" reads it
         from stdin. The code is never taken on the command line.
  enroll --preseed DIR
         Enrol from DIR/enrol-code (root 0600) on the data address the pin file names
         (DIR/bundle, else the installed bundle); the package's postinst runs it with
         /etc/amastan-agent. The code file is removed once spent (or unused, if already enrolled).
  run        The service (systemd amastan-agent.service runs it).
  status     Enrolment, token protection and service health.
  uninstall  Undo what the agent added to this PC and list what is left (run by apt remove).
  session [--status | --enrol] [--lang en|fr|ar]
             The desktop session helper, run as the signed-in user (never as root): status
             window and notifications, DLP justify dialog, safe-browsing open, browser CA, and
             the enrolment window.
  support-bundle [--out DIR]
             As root: write a support zip (root 0600) with the service, proxy, CA, network
             and journal details, secrets removed, and list what it holds.
  firewall-restore
             As root, at boot (amastan-agent-firewall.service, before the network): load the
             anti-bypass table the agent last loaded, after checking it was not changed.
`

// Main runs one command and returns the exit code (2: usage).
func Main(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "enroll":
		return cmdEnroll(args[1:], stdin, stdout, stderr)
	case "run":
		return cmdRun(stderr)
	case "status":
		return cmdStatus(stdout, stderr)
	case "uninstall":
		return cmdUninstall(stdout)
	case "session":
		return session.Main(args[1:], stdout, stderr)
	case "support-bundle":
		return cmdSupportBundle(args[1:], stdout, stderr)
	case "firewall-restore":
		return cmdFirewallRestore(stdout, stderr)
	case "help", "-h", "--help":
		fmt.Fprint(stdout, usageText)
		return 0
	}
	// The word is not echoed: it could be a code typed in the wrong place.
	fmt.Fprintf(stderr, "unknown command\n\n%s", usageText)
	return 2
}
