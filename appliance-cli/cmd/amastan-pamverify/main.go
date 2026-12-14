// amastan-pamverify checks a Linux account password via PAM. Build with -tags pam and CGO enabled.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
)

func main() {
	os.Exit(run())
}

func run() int {
	fs := flag.NewFlagSet("amastan-pamverify", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	user := fs.String("user", "", "PAM account name")
	if err := fs.Parse(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "usage: amastan-pamverify --user NAME")
		return 2
	}
	if strings.TrimSpace(*user) == "" {
		fmt.Fprintln(os.Stderr, "missing --user")
		return 2
	}
	password, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		fmt.Fprintln(os.Stderr, "read password:", err)
		return 2
	}
	password = strings.TrimSuffix(password, "\n")
	ok, err := pamAuthenticate(*user, password)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	if !ok {
		return 1
	}
	return 0
}
