package selftest

import (
	"bufio"
	"os"
	"strings"
)

// RuntimeEnvPaths is where the deploy records the box settings (doc 24 A3): product image first,
// then the lab fallback inside the project, then the older plane file (IPs only) that boxes deployed
// before runtime.env still have.
func RuntimeEnvPaths(root string) []string {
	return []string{
		"/etc/amastan/runtime.env",
		root + "/config/dynamic/runtime.env",
		root + "/config/dynamic/appliance-lan-ip.env",
	}
}

// UnquoteBash reverses bash `printf '%q'` for the forms it produces: plain words with backslash
// escapes, ” quoting, and $'…' ANSI-C quoting.
func UnquoteBash(s string) string {
	if strings.HasPrefix(s, "$'") && strings.HasSuffix(s, "'") {
		body := s[2 : len(s)-1]
		r := strings.NewReplacer(`\n`, "\n", `\t`, "\t", `\'`, "'", `\\`, `\`, `\"`, `"`)
		return r.Replace(body)
	}
	if len(s) >= 2 && s[0] == '\'' && s[len(s)-1] == '\'' {
		return s[1 : len(s)-1]
	}
	var b strings.Builder
	esc := false
	for _, ch := range s {
		if esc {
			b.WriteRune(ch)
			esc = false
			continue
		}
		if ch == '\\' {
			esc = true
			continue
		}
		b.WriteRune(ch)
	}
	return b.String()
}

// LoadRuntimeEnv reads KEY=value lines (values written with printf %q). Missing file → empty map.
func LoadRuntimeEnv(paths []string) (map[string]string, string) {
	for _, p := range paths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		defer f.Close()
		out := map[string]string{}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			k, v, ok := strings.Cut(line, "=")
			if !ok {
				continue
			}
			out[k] = UnquoteBash(v)
		}
		return out, p
	}
	return map[string]string{}, ""
}
