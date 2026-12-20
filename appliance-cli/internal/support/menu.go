package support

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// Fixed paths for the unprivileged menu side.
const (
	binSudo       = "/usr/bin/sudo"
	BreakglassBin = "/usr/local/bin/amastan-breakglass"
	maxLine       = 512
)

// Menu is the interactive support menu (runs as amastan-support).
type Menu struct {
	In       io.Reader
	Out      io.Writer
	Hostname string
	// Call runs one validated action as root (sudo amastan-breakglass support ...).
	Call func(words []string, out io.Writer) error
}

// SudoCall runs `sudo -n amastan-breakglass support <words>` with the
// terminal as its output. The sudoers drop-in allows only this command.
func SudoCall(words []string, out io.Writer) error {
	args := append([]string{"-n", BreakglassBin, "support"}, words...)
	cmd := exec.Command(binSudo, args...) //nolint:gosec // fixed binary; words validated
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C.UTF-8"}
	cmd.Stdin = nil
	cmd.Stdout, cmd.Stderr = out, out
	return cmd.Run()
}

func (m *Menu) printMenu() {
	fmt.Fprintln(m.Out, "")
	for i, a := range Actions {
		name := a.Name
		switch a.Arg {
		case ArgContainer:
			name += " <container>"
		case ArgUnit:
			name += " <unit>"
		case ArgEnvoyAcceptList:
			name += " <list>"
		}
		fmt.Fprintf(m.Out, " %2d  %-24s %s\n", i+1, name, a.Help)
	}
	fmt.Fprintln(m.Out, "  h  help                     Show this list")
	fmt.Fprintln(m.Out, "  q  quit                     Log out")
	fmt.Fprintln(m.Out, "")
	fmt.Fprintln(m.Out, `Type a number or a name, with its argument: "3 amastan-sidecar-a-1", "journal amastan-stack.service".`)
}

// Parse turns a typed line into action words ("3 x" -> "logs x").
func Parse(line string) []string {
	words := strings.Fields(line)
	if len(words) == 0 {
		return nil
	}
	if n, err := strconv.Atoi(words[0]); err == nil && n >= 1 && n <= len(Actions) {
		words[0] = Actions[n-1].Name
	}
	return words
}

// RunOnce runs one command given on the ssh command line (SSH_ORIGINAL_COMMAND).
func (m *Menu) RunOnce(command string) int {
	words := Parse(command)
	if len(words) == 0 {
		return 2
	}
	if len(words) > 8 || len(command) > maxLine {
		fmt.Fprintln(m.Out, "amastan support: command too long")
		return 2
	}
	if _, _, err := Validate(words); err != nil {
		// Recorded by the root side (support-cmd-refused:invalid), which prints the reason.
		_ = m.Call(words, m.Out)
		return 2
	}
	if err := m.Call(words, m.Out); err != nil {
		return 1
	}
	return 0
}

// Loop is the interactive menu; it returns when the engineer quits or the input ends.
func (m *Menu) Loop() int {
	fmt.Fprintf(m.Out, "Amastan support access%s\n", hostSuffix(m.Hostname))
	fmt.Fprintln(m.Out, "This is a fixed support menu, not a shell. Every command is recorded on the appliance.")
	m.printMenu()
	sc := bufio.NewScanner(m.In)
	sc.Buffer(make([]byte, maxLine), maxLine)
	for {
		fmt.Fprint(m.Out, "\nsupport> ")
		if !sc.Scan() {
			fmt.Fprintln(m.Out)
			return 0
		}
		words := Parse(sc.Text())
		if len(words) == 0 {
			continue
		}
		switch strings.ToLower(words[0]) {
		case "q", "quit", "exit", "logout":
			return 0
		case "h", "help", "?":
			m.printMenu()
			continue
		}
		a, arg, err := Validate(words)
		if err != nil {
			if len(words) <= 8 {
				_ = m.Call(words, io.Discard) // recorded as refused on the appliance
			}
			fmt.Fprintln(m.Out, err)
			continue
		}
		if a.Changes {
			what := a.Help
			if arg != "" {
				what += ": " + arg
			}
			fmt.Fprintf(m.Out, "%s. Type yes to go ahead: ", what)
			if !sc.Scan() {
				return 0
			}
			if strings.TrimSpace(strings.ToLower(sc.Text())) != "yes" {
				fmt.Fprintln(m.Out, "Not done.")
				continue
			}
		}
		if err := m.Call(words, m.Out); err != nil {
			fmt.Fprintf(m.Out, "(%s ended with an error)\n", a.Name)
		}
	}
}

func hostSuffix(h string) string {
	if h == "" {
		return ""
	}
	return " · " + h
}

// Main is the amastan-support-menu entry point: the login shell and sshd
// ForceCommand of amastan-support. As a login shell it is called as
// `amastan-support-menu -c <command>`; the command the client asked for is in
// SSH_ORIGINAL_COMMAND either way.
func Main() int {
	host, _ := os.Hostname()
	m := &Menu{In: os.Stdin, Out: os.Stdout, Hostname: host, Call: SudoCall}
	if cmd := commandFor(os.Getenv("SSH_ORIGINAL_COMMAND"), os.Args); cmd != "" {
		return m.RunOnce(cmd)
	}
	return m.Loop()
}

// MenuBin is where the image installs this program.
const MenuBin = "/usr/local/bin/amastan-support-menu"

// commandFor is the one-shot command, if any. With ForceCommand sshd runs
// `<shell> -c <ForceCommand>` and puts the client's command in
// SSH_ORIGINAL_COMMAND. Without ForceCommand (it should never be missing) the
// client's command is the -c argument; it is still only a menu action.
func commandFor(original string, argv []string) string {
	if c := strings.TrimSpace(original); c != "" {
		return c
	}
	if len(argv) == 3 && argv[1] == "-c" {
		c := strings.TrimSpace(argv[2])
		if c != MenuBin && c != "amastan-support-menu" {
			return c
		}
	}
	return ""
}
