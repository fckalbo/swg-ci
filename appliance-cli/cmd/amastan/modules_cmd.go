package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/modules"
)

// modulesRunner and stdinIsTTY are replaced by tests.
var (
	modulesRunner modules.Runner = modules.PrivRunner{}
	stdinIsTTY                   = func() bool {
		st, err := os.Stdin.Stat()
		return err == nil && st.Mode()&os.ModeCharDevice != 0
	}
	modulesStdin io.Reader = os.Stdin
)

// runModules implements `amastan modules show|on ID|off ID [--yes]` and returns the exit code.
func runModules(root, verb, id string, yes bool, stdout, stderr io.Writer) int {
	r := modulesRunner
	fail := func(err error) int {
		var ee *modules.ExitError
		if errors.As(err, &ee) {
			fmt.Fprintln(stderr, ee.Msg)
			return ee.Code
		}
		fmt.Fprintln(stderr, err)
		return 1
	}
	if verb == "show" {
		if err := modules.Show(root, r, stdout); err != nil {
			return fail(err)
		}
		return 0
	}
	if err := modules.Check(root, r, id); err != nil {
		return fail(err)
	}
	st, err := modules.Status(root, r)
	if err != nil {
		return fail(err)
	}
	// Already in state only when all three keys agree (a partial save is rewritten, after the prompt).
	already, err := modules.InState(r, st, verb == "on")
	if err != nil {
		return fail(err)
	}
	if already {
		fmt.Fprintln(stdout, modules.AlreadyMsg(verb == "on"))
		return 0
	}
	if !yes {
		fmt.Fprintln(stdout, modules.ConfirmPrompt)
		if !stdinIsTTY() {
			fmt.Fprintln(stderr, "not confirmed: nothing changed (use --yes to confirm without a terminal)")
			return 1
		}
		line, _ := bufio.NewReader(modulesStdin).ReadString('\n')
		if a := strings.ToLower(strings.TrimSpace(line)); a != "y" && a != "yes" {
			fmt.Fprintln(stderr, "not confirmed: nothing changed")
			return 1
		}
	}
	if err := modules.Switch(root, r, id, verb == "on", stdout); err != nil {
		return fail(err)
	}
	return 0
}
