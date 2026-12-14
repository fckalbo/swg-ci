package main

import (
	"fmt"
	"io"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/console"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
)

// setAdminName is console.SetAdminName (amastan-priv admin-name-set); tests replace it.
var setAdminName = console.SetAdminName

// runAdminUIName shows the Admin UI name, or changes it the same way as console
// menu 3: amastan-priv saves it and restarts the stack.
func runAdminUIName(args []string, clear bool, stdout, stderr io.Writer) int {
	env, _ := stackenv.ParseDotenv(stackenv.RuntimeEnvPath())
	current := strings.TrimSpace(env[stackenv.AdminNameKey])
	mgmt := strings.TrimSpace(env["SWG_MGMT_IP"])
	if len(args) == 0 && !clear {
		if current == "" {
			fmt.Fprintf(stdout, "Admin UI name: none (https://%s:8443/)\n", mgmt)
		} else {
			fmt.Fprintf(stdout, "Admin UI name: %s (https://%s:8443/)\n", current, current)
		}
		return 0
	}
	if clear && len(args) > 0 {
		fmt.Fprintln(stderr, "give a name or --clear, not both")
		return 2
	}
	name := ""
	if !clear {
		if !stackenv.ValidAdminName(args[0]) {
			fmt.Fprintln(stderr, "the name must look like swg or swg.corp.example (letters, digits and - between dots)")
			return 2
		}
		name = stackenv.NormalizeAdminName(args[0])
	}
	if name == stackenv.NormalizeAdminName(current) {
		fmt.Fprintln(stdout, "unchanged")
		return 0
	}
	fmt.Fprintln(stdout, "Applying: the Admin UI, its login and Grafana restart (about 2 minutes).")
	if err := setAdminName(name); err != nil {
		fmt.Fprintln(stderr, "not applied:", err)
		return 1
	}
	host := name
	if host == "" {
		host = mgmt
	}
	fmt.Fprintf(stdout, "Done. Admin UI: https://%s:8443/\n", host)
	return 0
}
