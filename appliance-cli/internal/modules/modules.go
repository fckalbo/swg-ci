// Package modules is the console verb behind `amastan modules`: show the resolved module set
// and switch the ai_guard module on or off. Only ai_guard can be switched here, and only on
// the Community pack. Every change goes through amastan-priv (runtime-set, stack-restart).
package modules

import (
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// GuardID is the only module that can be switched here.
const GuardID = "ai_guard"

const (
	keyModules = "AMASTAN_COMMUNITY_MODULES"
	keyEnabled = "SWG_MODULES_ENABLED"
	keyCompose = "SWG_COMPOSE_CMD"
	keyScheme  = "ADMIN_UI_SCHEME"

	// MsgLite and MsgOther are printed with exit code 2.
	MsgLite  = "ai_guard is not included in Amastan Lite."
	MsgOther = "Only ai_guard can be switched here; use Setup for other modules."
	// MsgPack is printed (exit 2) when the pack is neither community nor lite.
	MsgPack = "Only the Community pack can switch ai_guard."
	// MsgPartial is printed (exit 1) when a later runtime write failed: nothing is restarted.
	MsgPartial = "ai_guard was partly saved and is not active yet. Run the same command again."
	// ConfirmPrompt is asked before a switch unless --yes is given.
	ConfirmPrompt = "This restarts the stack and pauses browsing for about a minute. Continue? [y/N]"
)

// Runner reaches runtime.env and the stack through amastan-priv.
type Runner interface {
	RuntimeGet(key string) (string, error)
	RuntimeSet(kv string) error
	StackRestart() error
}

// ExitError is a refusal with the process exit code the CLI must use.
type ExitError struct {
	Code int
	Msg  string
}

func (e *ExitError) Error() string { return e.Msg }

var packInCompose = regexp.MustCompile(`compose/packs/([a-z0-9]+)-pack\.yml`)

// guardOverlay is the compose file SWG_COMPOSE_CMD holds exactly when ai_guard is on.
const guardOverlay = "compose/community/appliance-ai-guard.yml"

// pack is the deploy pack (lite or community): the pack file in SWG_COMPOSE_CMD that Setup
// wrote to runtime.env, else SWG_PACK in the stack .env.
func pack(root string, r Runner) (string, error) {
	cmd, err := r.RuntimeGet(keyCompose)
	if err != nil {
		return "", err
	}
	if m := packInCompose.FindStringSubmatch(cmd); m != nil {
		return m[1], nil
	}
	env, _ := stackenv.ParseDotenv(filepath.Join(root, ".env"))
	if p := strings.TrimSpace(env["SWG_PACK"]); p != "" {
		return p, nil
	}
	return "", fmt.Errorf("cannot tell which pack this appliance runs (run Setup first)")
}

func splitList(csv string) []string {
	var out []string
	for _, m := range strings.Split(csv, ",") {
		if m = strings.TrimSpace(m); m != "" {
			out = append(out, m)
		}
	}
	return out
}

func has(list []string, id string) bool {
	for _, m := range list {
		if m == id {
			return true
		}
	}
	return false
}

// current is the module list as the stack resolves it: the override when one is set, else the
// pack defaults. override is the raw AMASTAN_COMMUNITY_MODULES value.
func current(root string, r Runner, wizardPack, scheme string) (override string, list []string, err error) {
	override, err = r.RuntimeGet(keyModules)
	if err != nil {
		return "", nil, err
	}
	override = strings.TrimSpace(override)
	_, resolved, err := stackenv.CommunityComposeAndModules(root, wizardPack, scheme, override)
	if err != nil {
		return "", nil, err
	}
	return override, splitList(resolved), nil
}

// State is the module state as the stack resolves it.
type State struct {
	Pack    string   // lite or community
	Modules []string // the resolved list
	On      bool     // ai_guard is in the resolved list
}

// Status resolves the pack and its module list (Lite resolves with the Lite pack defaults).
func Status(root string, r Runner) (State, error) {
	p, err := pack(root, r)
	if err != nil {
		return State{}, err
	}
	wizard := "community"
	if p == "lite" {
		wizard = "community-lite"
	}
	scheme, _ := r.RuntimeGet(keyScheme)
	_, list, err := current(root, r, wizard, scheme)
	if err != nil {
		return State{}, err
	}
	return State{Pack: p, Modules: list, On: p != "lite" && has(list, GuardID)}, nil
}

// Show prints the pack, the resolved module list and whether ai_guard is on.
func Show(root string, r Runner, out io.Writer) error {
	st, err := Status(root, r)
	if err != nil {
		return err
	}
	state := "off"
	switch {
	case st.Pack == "lite":
		state = "not included in Amastan Lite"
	case st.On:
		state = "on"
	}
	fmt.Fprintf(out, "Pack: %s\nModules: %s\nai_guard: %s\n", st.Pack, strings.Join(st.Modules, ","), state)
	return nil
}

// Check refuses what cannot be switched: Lite, any other pack, and every module but ai_guard
// (exit code 2). The CLI and the console call it before they ask for confirmation.
func Check(root string, r Runner, id string) error {
	p, err := pack(root, r)
	if err != nil {
		return err
	}
	switch p {
	case "lite":
		return &ExitError{Code: 2, Msg: MsgLite}
	case "community":
	default:
		return &ExitError{Code: 2, Msg: MsgPack}
	}
	if id != GuardID {
		return &ExitError{Code: 2, Msg: MsgOther}
	}
	return nil
}

// InState reports whether all three keys a switch writes already agree with on: the module list
// (st.On), ai_guard in SWG_MODULES_ENABLED and the guard overlay in SWG_COMPOSE_CMD. After a
// partial save (the list write failed) they disagree, and the next switch rewrites all three.
func InState(r Runner, st State, on bool) (bool, error) {
	if st.On != on {
		return false, nil
	}
	enabled, err := r.RuntimeGet(keyEnabled)
	if err != nil {
		return false, err
	}
	cmd, err := r.RuntimeGet(keyCompose)
	if err != nil {
		return false, err
	}
	return has(splitList(enabled), GuardID) == on && strings.Contains(cmd, guardOverlay) == on, nil
}

// AlreadyMsg is printed instead of a restart when ai_guard already is in the requested state.
func AlreadyMsg(on bool) string {
	if on {
		return "ai_guard is already on."
	}
	return "ai_guard is already off."
}

// Switch turns ai_guard on or off: it computes the module list, the enabled list and the compose
// command, writes SWG_COMPOSE_CMD and SWG_MODULES_ENABLED first and AMASTAN_COMMUNITY_MODULES
// last (the list is the commit point Show reads), then restarts the stack once. A box already in
// the requested state (all three keys agree) is left alone.
func Switch(root string, r Runner, id string, on bool, out io.Writer) error {
	if err := Check(root, r, id); err != nil {
		return err
	}
	st, err := Status(root, r)
	if err != nil {
		return err
	}
	already, err := InState(r, st, on)
	if err != nil {
		return err
	}
	if already {
		fmt.Fprintln(out, AlreadyMsg(on))
		return nil
	}
	scheme, _ := r.RuntimeGet(keyScheme)
	var next []string
	for _, m := range st.Modules {
		if m != GuardID {
			next = append(next, m)
		}
	}
	if on {
		next = append(next, GuardID)
	}
	csv := strings.Join(next, ",")
	composeCmd, enabled, err := stackenv.CommunityComposeAndModules(root, "community", scheme, csv)
	if err != nil {
		return err
	}
	for i, kv := range []string{keyCompose + "=" + composeCmd, keyEnabled + "=" + enabled, keyModules + "=" + csv} {
		if err := r.RuntimeSet(kv); err != nil {
			if i > 0 {
				return &ExitError{Code: 1, Msg: MsgPartial}
			}
			return fmt.Errorf("not applied: %w", err)
		}
	}
	if err := r.StackRestart(); err != nil {
		return fmt.Errorf("saved, but the stack restart failed: %w", err)
	}
	state := "off"
	if on {
		state = "on"
	}
	fmt.Fprintf(out, "ai_guard is %s. The stack is restarting; browsing pauses for about a minute.\n", state)
	return nil
}

// PrivRunner is the Runner for the appliance: runtime.env is read directly, every change goes
// through amastan-priv (runtime-set, stack-restart).
type PrivRunner struct{}

func (PrivRunner) RuntimeGet(key string) (string, error) {
	env, err := stackenv.ParseDotenv(stackenv.RuntimeEnvPath())
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(env[key]), nil
}

func privCall(args ...string) error {
	out, err := exec.Command(plan.ResolvePrivBin(), args...).CombinedOutput() //nolint:gosec // fixed verbs, values checked by amastan-priv
	if err != nil {
		lines := strings.Split(strings.TrimSpace(string(out)), "\n")
		if msg := strings.TrimSpace(lines[len(lines)-1]); msg != "" {
			return errors.New(msg)
		}
		return err
	}
	return nil
}

func (PrivRunner) RuntimeSet(kv string) error { return privCall(priv.VerbRuntimeSet, kv) }
func (PrivRunner) StackRestart() error        { return privCall(priv.VerbStackRestart) }
