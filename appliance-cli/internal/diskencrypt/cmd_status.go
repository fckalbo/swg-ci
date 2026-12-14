package diskencrypt

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
)

// RunDiskCLI implements `amastan disk status [--json] [--root DIR]`.
func RunDiskCLI(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("disk", flag.ExitOnError)
	fs.SetOutput(stderr)
	asJSON := fs.Bool("json", false, "print JSON status")
	root := fs.String("root", "", "state root for tests")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if fs.NArg() < 1 || fs.Arg(0) != "status" {
		_, _ = fmt.Fprintln(stderr, "usage: amastan disk status [--json] [--root DIR]")
		return 2
	}
	st, err := LoadState(*root)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	pub := FromState(st)
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(pub); err != nil {
			_, _ = fmt.Fprintln(stderr, err)
			return 1
		}
		return 0
	}
	line, err := StatusHuman(*root)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, line)
	return 0
}
