package update

// W9-4 §7.1 (rulings R3, R3b): the production glue of the upgrade pre-check's directory probe.
//
// What the upgrade changes is the SOURCE address of LDAP traffic: once W9-1e's management egress is
// in place, Keycloak leaves SNAT'd to SWG_MGMT_IP. So the probe measures exactly that: from the
// host, each directory address is dialled (TCP, 5 s) with the source bound to SWG_MGMT_IP. It is
// never bound to SWG_DATA_IP, and it never connects from a container (a container's connection
// leaves by Docker's masquerade with whatever source the host route picks, which is not what the
// upgrade changes). The host resolves names with its own resolver; Keycloak's resolver is Docker's,
// which forwards to the same host resolver (Lab G confirms).
//
// keycloak-init lists the addresses only (--directory-targets: the LDAP component's connectionUrl,
// never the bind credential), run once through the installed compose command as root with a
// scrubbed environment and the fixed docker path. Update bundles carry no compose files today
// (config_paths is empty), so this is the installed tree; a release without --directory-targets
// gives no answer, which is the plain "could not check" warning.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

const (
	directoryProbeTimeout = 90 * time.Second
	directoryDialTimeout  = 5 * time.Second
	maxDirectoryTargets   = 16
)

// directoryProbeArgv is the full argv (from "docker") of the keycloak-init run that lists the
// directory addresses, and whether single sign-on is on (--profile sso: keycloak-init exists only
// there). The compose command must be "docker compose" with only -p / -f / --profile and values.
func directoryProbeArgv(composeCmd string) ([]string, bool, error) {
	tokens := strings.Fields(composeCmd)
	if len(tokens) < 3 || tokens[0] != "docker" || tokens[1] != "compose" {
		return nil, false, fmt.Errorf("SWG_COMPOSE_CMD must start with \"docker compose\"")
	}
	sso := false
	for i := 2; i < len(tokens); i += 2 {
		if i+1 >= len(tokens) {
			return nil, false, fmt.Errorf("SWG_COMPOSE_CMD: %s needs a value", tokens[i])
		}
		switch tokens[i] {
		case "-p", "-f":
		case "--profile":
			sso = sso || tokens[i+1] == "sso"
		default:
			return nil, false, fmt.Errorf("SWG_COMPOSE_CMD: unexpected token %q", tokens[i])
		}
	}
	argv := append([]string{}, tokens...)
	argv = append(argv, "run", "--rm", "--no-deps", "-T", "keycloak-init",
		"python3", "/scripts/keycloak_configure_ai_swg.py", "--directory-targets")
	return argv, sso, nil
}

// parseDirectoryTargets reads the last JSON line: {"applicable": bool, "targets": ["host:port"]}.
// An applicable answer needs at least one well-formed host:port; anything else is no answer.
func parseDirectoryTargets(stdout []byte) (bool, []string, error) {
	lines := strings.Split(strings.TrimSpace(string(stdout)), "\n")
	for i := len(lines) - 1; i >= 0; i-- {
		line := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var doc struct {
			Applicable *bool     `json:"applicable"`
			Targets    *[]string `json:"targets"`
		}
		if err := json.Unmarshal([]byte(line), &doc); err != nil || doc.Applicable == nil || doc.Targets == nil {
			return false, nil, fmt.Errorf("directory probe: unreadable answer")
		}
		if !*doc.Applicable {
			return false, nil, nil
		}
		targets := *doc.Targets
		if len(targets) == 0 || len(targets) > maxDirectoryTargets {
			return false, nil, fmt.Errorf("directory probe: unreadable answer")
		}
		for _, t := range targets {
			host, port, err := net.SplitHostPort(t)
			n, perr := strconv.Atoi(port)
			if err != nil || host == "" || perr != nil || n < 1 || n > 65535 {
				return false, nil, fmt.Errorf("directory probe: unreadable answer")
			}
		}
		return true, append([]string{}, targets...), nil
	}
	return false, nil, fmt.Errorf("directory probe: no answer")
}

// dialFromMgmt connects to every target with the source address bound to mgmtIP (port chosen by
// the kernel) and returns those that did not answer. mgmtIP must be a usable unicast address.
func dialFromMgmt(targets []string, mgmtIP string) ([]string, error) {
	ip := net.ParseIP(strings.TrimSpace(mgmtIP))
	if ip == nil || ip.IsUnspecified() || ip.IsMulticast() {
		return nil, fmt.Errorf("directory probe: the management address %q is not usable", mgmtIP)
	}
	network := "tcp6"
	if ip.To4() != nil {
		network = "tcp4"
	}
	d := net.Dialer{Timeout: directoryDialTimeout, LocalAddr: &net.TCPAddr{IP: ip}}
	var unreached []string
	for _, t := range targets {
		c, err := d.Dial(network, t)
		if err != nil {
			unreached = append(unreached, t)
			continue
		}
		_ = c.Close()
	}
	return unreached, nil
}

// probeDirectoryFromMgmt is Deps.DirectoryFromMgmt on the appliance.
func probeDirectoryFromMgmt() (DirectoryProbe, error) {
	env, err := loadRuntimeEnv()
	if err != nil {
		return DirectoryProbe{}, err
	}
	composeCmd := strings.TrimSpace(env["SWG_COMPOSE_CMD"])
	argv, sso, err := directoryProbeArgv(composeCmd)
	if err != nil {
		return DirectoryProbe{}, err
	}
	if !sso {
		return DirectoryProbe{Applicable: false}, nil
	}
	mgmtIP := strings.TrimSpace(env["SWG_MGMT_IP"]) // never SWG_DATA_IP
	if net.ParseIP(mgmtIP) == nil {
		return DirectoryProbe{}, fmt.Errorf("directory probe: SWG_MGMT_IP missing from runtime.env")
	}
	install := InstallRoot()
	if _, err := stackenv.ValidateComposeCmd(install, composeCmd); err != nil {
		return DirectoryProbe{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), directoryProbeTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, dockerBin(), argv[1:]...) //nolint:gosec // fixed absolute path; compose argv validated
	cmd.Env = priv.CleanExecEnv()
	cmd.Dir = install
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = io.Discard // keycloak-init's errors may name hosts; the warning stays plain
	cmd.WaitDelay = 5 * time.Second
	if err := cmd.Run(); err != nil {
		return DirectoryProbe{}, fmt.Errorf("directory probe: keycloak-init did not answer")
	}
	applicable, targets, err := parseDirectoryTargets(out.Bytes())
	if err != nil || !applicable {
		return DirectoryProbe{Applicable: false}, err
	}
	unreached, err := dialFromMgmt(targets, mgmtIP)
	if err != nil {
		return DirectoryProbe{}, err
	}
	return DirectoryProbe{
		Applicable: true,
		Reachable:  len(unreached) < len(targets),
		MgmtIP:     mgmtIP,
		Unreached:  unreached,
	}, nil
}

// printWarnings writes one "WARNING: <msg>" line per pre-check warning (none: nothing).
func printWarnings(w io.Writer, ws []Warning) {
	for _, x := range ws {
		fmt.Fprintf(w, "WARNING: %s\n", x.Msg)
	}
}

type warningJSON struct {
	Key string `json:"key"`
	Msg string `json:"msg"`
}

// warningsJSON is the --json form: always a list, empty when there is nothing to say.
func warningsJSON(ws []Warning) []warningJSON {
	out := make([]warningJSON, 0, len(ws))
	for _, x := range ws {
		out = append(out, warningJSON{Key: x.Key, Msg: x.Msg})
	}
	return out
}
