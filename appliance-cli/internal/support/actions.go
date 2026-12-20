// Package support is the vendor support menu behind break-glass SSH (BG1).
//
// A support engineer who logs in as amastan-support gets a fixed menu, never a
// shell (sshd ForceCommand and the account's login shell are both
// amastan-support-menu). Each menu entry runs
//
//	sudo -n /usr/local/bin/amastan-breakglass support <action> [arg]
//
// which checks that a break-glass window is open, records the command in
// /var/log/amastan/breakglass.log and runs a fixed program (absolute path, no
// shell, fixed environment, timeout, capped output). Diagnostics are read-only;
// the only changes are restarting one Amastan container, restarting the stack
// and rerunning the self-test.
package support

import (
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

// ArgKind is what an action's single argument may be.
type ArgKind int

const (
	ArgNone            ArgKind = iota
	ArgContainer               // a container of the Amastan compose project
	ArgUnit                    // a systemd unit from unitAllowed
	ArgPlaneCIDR               // IPv4 CIDR for change-mgmt-address / change-data-address (F-110)
	ArgEnvoyAcceptList         // AMASTAN_ENVOY_ACCEPT_ATTACHED_SUBNETS value, or EnvoyAcceptClear (W6R-ENVOY-REACH)
)

// EnvoyAcceptClear is the envoy-accept-subnets argument that clears the list (an empty word cannot be typed).
const EnvoyAcceptClear = "-"

// Action is one support menu entry.
type Action struct {
	Name    string
	Arg     ArgKind
	Changes bool // restarts something (the menu asks for confirmation)
	Timeout time.Duration
	Help    string
}

// Actions is the complete list, in menu order.
var Actions = []Action{
	{Name: "status", Timeout: time.Minute, Help: "Appliance status (amastan status)"},
	{Name: "containers", Timeout: 30 * time.Second, Help: "Amastan containers and their state"},
	{Name: "logs", Arg: ArgContainer, Timeout: 30 * time.Second, Help: "Last 300 log lines of one container"},
	{Name: "journal", Arg: ArgUnit, Timeout: 30 * time.Second, Help: "Last 300 journal lines of one host unit"},
	{Name: "resources", Timeout: 30 * time.Second, Help: "Disk, memory, load and uptime"},
	{Name: "network", Timeout: 30 * time.Second, Help: "Addresses, routes and listening ports"},
	{Name: "audit", Timeout: 10 * time.Second, Help: "Last support access audit lines"},
	{Name: "selftest", Changes: true, Timeout: 5 * time.Minute, Help: "Run the appliance self-test again"},
	{Name: "restart", Arg: ArgContainer, Changes: true, Timeout: 3 * time.Minute, Help: "Restart one Amastan container"},
	{Name: "restart-stack", Changes: true, Timeout: 20 * time.Minute, Help: "Restart all Amastan containers"},
	{Name: "change-mgmt-address", Arg: ArgPlaneCIDR, Changes: true, Timeout: 5 * time.Minute, Help: "Change the management address (IPv4 CIDR; netplan try)"},
	{Name: "change-data-address", Arg: ArgPlaneCIDR, Changes: true, Timeout: 25 * time.Minute, Help: "Change the data address (IPv4 CIDR; netplan try + stack restart)"},
	// W6R-ENVOY-REACH: on a release image only support can accept an attached network outside the Envoy
	// proxy guard's deny list (runtime-set's rules, then the restart-stack sequence).
	{Name: "envoy-accept-subnets", Arg: ArgEnvoyAcceptList, Changes: true, Timeout: 20 * time.Minute, Help: "Set the Envoy accepted attached subnets (exact CIDRs, comma-separated; - clears), then restart all Amastan containers"},
}

// Lookup returns the action called name.
func Lookup(name string) (Action, bool) {
	for _, a := range Actions {
		if a.Name == name {
			return a, true
		}
	}
	return Action{}, false
}

var (
	containerRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_.-]{0,127}$`)
	unitRe      = regexp.MustCompile(`^amastan-[a-z0-9-]{1,64}\.(service|timer)$`)
	// Host units outside the amastan-* family that support may read.
	unitExtra = map[string]bool{
		"docker.service": true, "ssh.service": true, "ssh.socket": true,
		"systemd-networkd.service": true, "chrony.service": true,
		"getty@tty1.service": true, "systemd-timesyncd.service": true,
	}
)

func unitAllowed(u string) bool { return unitRe.MatchString(u) || unitExtra[u] }

// Validate checks words (action and optional argument) against the table. It
// is the grammar for both the menu (as amastan-support) and the root side.
func Validate(words []string) (Action, string, error) {
	if len(words) == 0 {
		return Action{}, "", fmt.Errorf("no action")
	}
	a, ok := Lookup(words[0])
	if !ok {
		return Action{}, "", fmt.Errorf("unknown action %q (type help)", clip(words[0]))
	}
	switch a.Arg {
	case ArgNone:
		if len(words) != 1 {
			return Action{}, "", fmt.Errorf("%s takes no argument", a.Name)
		}
		return a, "", nil
	default:
		if len(words) != 2 {
			return Action{}, "", fmt.Errorf("%s needs one %s", a.Name, argName(a.Arg))
		}
	}
	arg := words[1]
	switch a.Arg {
	case ArgContainer:
		if !containerRe.MatchString(arg) {
			return Action{}, "", fmt.Errorf("not a container name: %q", clip(arg))
		}
	case ArgUnit:
		if !unitAllowed(arg) {
			return Action{}, "", fmt.Errorf("unit not allowed: %q (amastan-*.service/timer, docker, ssh, systemd-networkd, chrony)", clip(arg))
		}
	case ArgPlaneCIDR:
		if err := priv.ValidatePlaneAddressCIDR(arg); err != nil {
			return Action{}, "", err
		}
		plane := "mgmt"
		if a.Name == "change-data-address" {
			plane = "data"
		}
		if err := priv.RefusePlaneAddressChange(plane, arg); err != nil {
			return Action{}, "", err
		}
	case ArgEnvoyAcceptList:
		// runtime-set's own check, before the window, the audit line or any program (W6R-ENVOY-REACH).
		if arg == "" {
			return Action{}, "", fmt.Errorf("%s needs %s", a.Name, argName(a.Arg))
		}
		if arg != EnvoyAcceptClear {
			if err := priv.ValidateRuntimeValue(priv.EnvoyAcceptAttachedSubnetsKey, arg); err != nil {
				return Action{}, "", err
			}
		}
	}
	return a, arg, nil
}

func argName(k ArgKind) string {
	switch k {
	case ArgContainer:
		return "container name (see containers)"
	case ArgUnit:
		return "unit name, e.g. amastan-stack.service"
	case ArgPlaneCIDR:
		return "IPv4 CIDR, e.g. 192.0.2.10/24"
	case ArgEnvoyAcceptList:
		return "subnet list, e.g. 192.168.16.0/20 (exact subnets, comma-separated; - clears)"
	}
	return "argument"
}

func clip(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, s)
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}
