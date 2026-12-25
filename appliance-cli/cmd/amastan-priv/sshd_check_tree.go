package main

// W9 item 7 rebase round, B (RULINGS (CTO) W9 ITEM 7 GROK ROUND and REBASE ROUND): sshd -t runs on
// a private copy of the sshd tree as it will be after the install, never on the live main file
// (which Includes the live sshd_config.d, the OLD 40-amastan-hardening.conf among it).
//
//   - The main file is a copy of the box's /etc/ssh/sshd_config, every line in place. Each Include
//     argument that names a pattern in /etc/ssh/sshd_config.d (absolute, or relative: sshd reads a
//     relative Include under /etc/ssh; double quotes stripped) becomes the same pattern in a private
//     0700 copy of the directory (<check dir>/sshd_config.d). Any other argument is kept as it is.
//   - The copy holds the new 40- and every other entry of the live directory but the old 40-, under
//     the same names, so any glob loads them in the order sshd will after the install. Each entry
//     must be a regular file read without following a link (readSSHDDropIn); any other kind fails
//     closed (sshd_include_unfaithful, W9 item 7 delta round).
//   - A form the check cannot make faithful fails closed, nothing installed:
//     sshd_config_missing (no main file), sshd_include_nested (an Include of sshd_config.d in a file
//     the tree includes: another included file, a drop-in), sshd_include_unfaithful (a glob in the
//     directory part, another path to the same directory, an unbalanced quote, a drop-in
//     that is a symlink, a directory, a fifo or any other kind but a regular file).
//   - A main file with no Include of sshd_config.d: -t runs on that tree as it stands; the caller
//     installs the 40- and notes sshd_hardening_not_included (sshd will not read it there).

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"golang.org/x/sys/unix"
)

const (
	sshdMainHost    = "/etc/ssh/sshd_config"
	sshdDropInsHost = "/etc/ssh/sshd_config.d"
	sshdHarden40    = "40-amastan-hardening.conf"

	sshdConfigMissing     = "sshd_config_missing"
	sshdIncludeNested     = "sshd_include_nested"
	sshdIncludeUnfaithful = "sshd_include_unfaithful"
	// noteSSHDHardeningNotIncluded: the box's sshd_config does not include sshd_config.d, so sshd
	// does not read the hardening drop-in the update installed (the update result carries it).
	noteSSHDHardeningNotIncluded = "sshd_hardening_not_included"

	sshdMaxIncludeDepth = 8
	sshdMaxFileBytes    = 1 << 20
)

// sshdTreeError is a form the check cannot make faithful.
func sshdTreeError(reason, format string, a ...any) error {
	return fmt.Errorf("sshd -t cannot check the tree after the install (%s): %s; nothing installed", reason, fmt.Sprintf(format, a...))
}

// sshdIncludeArgs splits the arguments of an Include line: whitespace separated, a double-quoted
// argument kept whole (its quotes stripped). quoted reports, per argument, whether it was quoted.
func sshdIncludeArgs(rest string) (args []string, quoted []bool, err error) {
	s := strings.TrimSpace(rest)
	for s != "" {
		if s[0] == '"' {
			end := strings.IndexByte(s[1:], '"')
			if end < 0 {
				return nil, nil, fmt.Errorf("unbalanced quote in %q", rest)
			}
			args = append(args, s[1:1+end])
			quoted = append(quoted, true)
			s = strings.TrimSpace(s[2+end:])
			continue
		}
		end := strings.IndexAny(s, " \t")
		if end < 0 {
			end = len(s)
		}
		tok := s[:end]
		if strings.Contains(tok, `"`) {
			return nil, nil, fmt.Errorf("unbalanced quote in %q", rest)
		}
		args = append(args, tok)
		quoted = append(quoted, false)
		s = strings.TrimSpace(s[end:])
	}
	return args, quoted, nil
}

// sshdIncludeLine: the arguments of line when it is an Include line (keyword in any case).
func sshdIncludeLine(line string) (rest string, ok bool) {
	t := strings.TrimLeft(line, " \t")
	i := strings.IndexAny(t, " \t=")
	if i < 0 || !strings.EqualFold(t[:i], "Include") {
		return "", false
	}
	return strings.TrimLeft(t[i:], " \t="), true
}

// sshdHostPattern is the host path an Include argument names (relative: under /etc/ssh).
func sshdHostPattern(arg string) string {
	if !strings.HasPrefix(arg, "/") {
		arg = "/etc/ssh/" + arg
	}
	return path.Clean(arg)
}

// sshdNamesDropIns: the argument names a pattern in sshd_config.d (rewrite it), or a form that may
// reach it otherwise (refuse: a glob in the directory part, another path to the directory).
func sshdNamesDropIns(arg string) (dropIn bool, err error) {
	p := sshdHostPattern(arg)
	dir := path.Dir(p)
	if dir == sshdDropInsHost {
		return true, nil
	}
	if strings.ContainsAny(dir, "*?[") {
		return false, sshdTreeError(sshdIncludeUnfaithful, "Include %s has a glob in its directory part", arg)
	}
	live, err1 := filepath.EvalSymlinks(priv.PathInRoot(dir))
	drop, err2 := filepath.EvalSymlinks(priv.PathInRoot(sshdDropInsHost))
	if err1 == nil && err2 == nil && live == drop {
		return false, sshdTreeError(sshdIncludeUnfaithful, "Include %s reaches %s by another path", arg, sshdDropInsHost)
	}
	return false, nil
}

// sshdScanNested refuses an Include of sshd_config.d in a file the tree includes (host path name).
func sshdScanNested(host string, depth int) error {
	if depth > sshdMaxIncludeDepth {
		return sshdTreeError(sshdIncludeUnfaithful, "Include nested deeper than %d at %s", sshdMaxIncludeDepth, host)
	}
	body, err := readSSHDFile(priv.PathInRoot(host))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("sshd -t: read %s: %w", host, err)
	}
	for _, line := range strings.Split(body, "\n") {
		rest, ok := sshdIncludeLine(line)
		if !ok {
			continue
		}
		args, _, err := sshdIncludeArgs(rest)
		if err != nil {
			return sshdTreeError(sshdIncludeUnfaithful, "%s: %v", host, err)
		}
		for _, a := range args {
			dropIn, err := sshdNamesDropIns(a)
			if err != nil {
				return err
			}
			if dropIn {
				return sshdTreeError(sshdIncludeNested, "%s includes %s (%s)", host, sshdDropInsHost, a)
			}
			if err := sshdScanMatches(a, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// sshdScanMatches scans every file an argument kept as it is matches.
func sshdScanMatches(arg string, depth int) error {
	p := sshdHostPattern(arg)
	matches, err := filepath.Glob(priv.PathInRoot(p))
	if err != nil {
		return sshdTreeError(sshdIncludeUnfaithful, "Include %s: %v", arg, err)
	}
	for _, m := range matches {
		host := "/" + strings.TrimPrefix(strings.TrimPrefix(m, strings.TrimSuffix(priv.LiveRoot(), "/")), "/")
		if err := sshdScanNested(host, depth); err != nil {
			return err
		}
	}
	return nil
}

// readSSHDFile reads a regular file of at most 1 MiB.
func readSSHDFile(p string) (string, error) {
	st, err := os.Stat(p)
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Size() > sshdMaxFileBytes {
		return "", fmt.Errorf("%s is not a regular file of at most %d bytes", p, sshdMaxFileBytes)
	}
	b, err := os.ReadFile(p)
	return string(b), err
}

// readSSHDDropIn reads a live entry of sshd_config.d for the copy: opened O_NOFOLLOW (and
// O_NONBLOCK, so a fifo never blocks the open), then fstat. A symlink, a directory, a fifo or any
// other kind but a regular file of at most 1 MiB fails closed with sshd_include_unfaithful, naming
// the entry: the copy could not be what sshd reads after the install (W9 item 7 delta round, P2).
func readSSHDDropIn(live, name string) (string, error) {
	host := sshdDropInsHost + "/" + name
	fd, err := unix.Open(filepath.Join(live, name), unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if errors.Is(err, unix.ELOOP) {
		return "", sshdTreeError(sshdIncludeUnfaithful, "%s is a symlink, not a regular file", host)
	}
	if err != nil {
		return "", fmt.Errorf("sshd -t: open %s: %w; nothing installed", host, err)
	}
	f := os.NewFile(uintptr(fd), host)
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("sshd -t: stat %s: %w; nothing installed", host, err)
	}
	if !st.Mode().IsRegular() {
		return "", sshdTreeError(sshdIncludeUnfaithful, "%s is not a regular file (%s)", host, sshdEntryKind(st.Mode()))
	}
	if st.Size() > sshdMaxFileBytes {
		return "", sshdTreeError(sshdIncludeUnfaithful, "%s is larger than %d bytes", host, sshdMaxFileBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, sshdMaxFileBytes+1))
	if err != nil {
		return "", fmt.Errorf("sshd -t: read %s: %w; nothing installed", host, err)
	}
	if len(b) > sshdMaxFileBytes {
		return "", sshdTreeError(sshdIncludeUnfaithful, "%s is larger than %d bytes", host, sshdMaxFileBytes)
	}
	return string(b), nil
}

// sshdEntryKind names a file type for the refusal.
func sshdEntryKind(m os.FileMode) string {
	switch {
	case m.IsDir():
		return "a directory"
	case m&os.ModeNamedPipe != 0:
		return "a fifo"
	case m&os.ModeSocket != 0:
		return "a socket"
	case m&os.ModeCharDevice != 0:
		return "a character device"
	case m&os.ModeDevice != 0:
		return "a block device"
	default:
		return "type " + m.Type().String()
	}
}

// buildSSHDCheckTree writes, in the private dir, the main file and the drop-in copy for the new
// drop-in src. It returns the main file and whether the main file includes sshd_config.d.
func buildSSHDCheckTree(dir, src string) (main string, included bool, err error) {
	body, err := readSSHDFile(priv.PathInRoot(sshdMainHost))
	if errors.Is(err, os.ErrNotExist) {
		return "", false, sshdTreeError(sshdConfigMissing, "%s is missing (sshd cannot start without it)", sshdMainHost)
	}
	if err != nil {
		return "", false, sshdTreeError(sshdConfigMissing, "%s: %v", sshdMainHost, err)
	}
	drop := filepath.Join(dir, "sshd_config.d")
	if err := os.Mkdir(drop, 0o700); err != nil {
		return "", false, err
	}
	if err := os.Chmod(drop, 0o700); err != nil {
		return "", false, err
	}
	// The drop-ins after the install: the live ones but the old 40-, then the new 40-.
	live := priv.PathInRoot(sshdDropInsHost)
	ents, err := os.ReadDir(live)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", false, fmt.Errorf("sshd -t: read %s: %w", sshdDropInsHost, err)
	}
	for _, e := range ents {
		if e.Name() == sshdHarden40 {
			continue
		}
		host := sshdDropInsHost + "/" + e.Name()
		b, err := readSSHDDropIn(live, e.Name())
		if err != nil {
			return "", false, err
		}
		if err := sshdScanNested(host, 1); err != nil {
			return "", false, err
		}
		if err := os.WriteFile(filepath.Join(drop, e.Name()), []byte(b), 0o600); err != nil {
			return "", false, err
		}
	}
	newBody, err := readSSHDFile(src)
	if err != nil {
		return "", false, fmt.Errorf("sshd -t %s: %w", src, err)
	}
	for _, line := range strings.Split(newBody, "\n") {
		if rest, ok := sshdIncludeLine(line); ok {
			args, _, aerr := sshdIncludeArgs(rest)
			for _, a := range args {
				if d, _ := sshdNamesDropIns(a); d {
					return "", false, sshdTreeError(sshdIncludeNested, "the new %s includes %s", sshdHarden40, sshdDropInsHost)
				}
			}
			if aerr != nil {
				return "", false, sshdTreeError(sshdIncludeUnfaithful, "the new %s: %v", sshdHarden40, aerr)
			}
		}
	}
	if err := os.WriteFile(filepath.Join(drop, sshdHarden40), []byte(newBody), 0o600); err != nil {
		return "", false, err
	}
	// The main file, its Includes of sshd_config.d pointed at the copy.
	lines := strings.Split(body, "\n")
	for i, line := range lines {
		rest, ok := sshdIncludeLine(line)
		if !ok {
			continue
		}
		args, quoted, err := sshdIncludeArgs(rest)
		if err != nil {
			return "", false, sshdTreeError(sshdIncludeUnfaithful, "%s: %v", sshdMainHost, err)
		}
		out := make([]string, len(args))
		for j, a := range args {
			dropIn, err := sshdNamesDropIns(a)
			if err != nil {
				return "", false, err
			}
			if dropIn {
				included = true
				a = filepath.Join(drop, path.Base(sshdHostPattern(a)))
			} else if err := sshdScanMatches(a, 1); err != nil {
				return "", false, err
			}
			if quoted[j] || strings.ContainsAny(a, " \t") {
				a = `"` + a + `"`
			}
			out[j] = a
		}
		indent := line[:len(line)-len(strings.TrimLeft(line, " \t"))]
		lines[i] = indent + "Include " + strings.Join(out, " ")
	}
	main = filepath.Join(dir, "sshd_config")
	if err := os.WriteFile(main, []byte(strings.Join(lines, "\n")), 0o600); err != nil {
		return "", false, err
	}
	return main, included, nil
}
