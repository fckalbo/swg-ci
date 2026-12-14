// Command amastan-priv is the privileged helper (verb allowlist, audited).
package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) < 1 {
		fmt.Fprintln(os.Stderr, "usage: amastan-priv <verb> [args]")
		return 2
	}
	verb, rest := args[0], args[1:]
	if err := priv.Parse(verb, rest); err != nil {
		fmt.Fprintln(os.Stderr, err)
		audit(verb, rest, "error:"+err.Error())
		return 2
	}
	if os.Getenv("AMASTAN_PRIV_DRY") == "1" {
		if !diskencrypt.TestOverridesActive() {
			fmt.Fprintln(os.Stderr, "amastan-priv: refusing AMASTAN_PRIV_DRY without "+diskencrypt.DisposableVMMarker)
			audit(verb, rest, "error:dry_refused")
			return 2
		}
		fmt.Fprintf(os.Stdout, "dry %s %s\n", verb, strings.Join(rest, " "))
		audit(verb, rest, "ok")
		return 0
	}
	var runErr error
	switch verb {
	case priv.VerbDiskEnrolStep:
		if len(rest) != 1 {
			audit(verb, rest, "error:usage")
			return 2
		}
		priv.ScrubProcessEnv()
		code := runDiskEnrolStep(rest[0])
		if code != 0 {
			audit(verb, rest, fmt.Sprintf("error:exit_%d", code))
		} else {
			audit(verb, rest, "ok")
		}
		return code
	case priv.VerbDiskStatus:
		code := runDiskStatus()
		if code != 0 {
			audit(verb, rest, fmt.Sprintf("error:exit_%d", code))
		} else {
			audit(verb, rest, "ok")
		}
		return code
	case priv.VerbMarkDiskEncryptionRequired:
		if err := diskencrypt.MarkDiskEncryptionRequired(); err != nil {
			fmt.Fprintln(os.Stderr, err)
			audit(verb, rest, "error:"+err.Error())
			return 1
		}
		audit(verb, rest, "ok")
		return 0
	default:
		priv.ScrubProcessEnv()
		runErr = runLiveVerb(verb, rest)
	}
	if runErr != nil {
		fmt.Fprintln(os.Stderr, runErr)
		audit(verb, rest, "error:"+runErr.Error())
		return 1
	}
	audit(verb, rest, "ok")
	return 0
}

func audit(verb string, args []string, result string) {
	path := diskencrypt.ResolvePrivAuditPath()
	_ = os.MkdirAll(filepath.Dir(path), 0o750)
	line := fmt.Sprintf("%s verb=%s args=%q result=%s\n", time.Now().UTC().Format(time.RFC3339), verb, args, result)
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o640)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line)
}
