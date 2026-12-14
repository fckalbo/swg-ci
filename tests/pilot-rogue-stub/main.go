// f002-rogue: the rogue appliance stub for the F-002 proof window (runbook
// briefs/w2-f002-window.md, section 1.5). A test tool: it plays an appliance that the Windows
// agent must NOT obey (mode s1) and a fake appliance with its own test bundle that drives the
// migration code (mode s2). It listens on 127.0.0.1 only. See README.md.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"syscall"
	"time"
)

const (
	defHTTP    = 18010
	defHTTPS   = 18443
	defOtherCA = 18444
	defDecoy   = 18011
)

func usage(w io.Writer) {
	fmt.Fprint(w, `f002-rogue: rogue appliance stub for the F-002 proof (127.0.0.1 only)

  f002-rogue serve -mode s1 -real-bundle DIR [-case NAME] [-log FILE] [-allow-sections-http]
  f002-rogue serve -mode s2 -test-bundle DIR [-case NAME] [-log FILE]
  f002-rogue case NAME            switch the running stub to another case
  f002-rogue cases                list every mode and case, and what a correct agent does
  f002-rogue summary -log FILE    per case: acks, refusal codes, alerts
  f002-rogue mkbundle -out DIR    a throwaway "real appliance" bundle for a rehearsal
  f002-rogue canon                (test helper) signed bytes for JSON lines on stdin, as hex

Ports (all on 127.0.0.1): -http-port 18010  -https-port 18443  -other-port 18444  -decoy-port 18011
`)
}

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "case":
		err = cmdCase(os.Args[2:])
	case "cases":
		cmdCases(os.Stdout)
	case "summary":
		err = cmdSummary(os.Args[2:], os.Stdout)
	case "mkbundle":
		err = cmdMkBundle(os.Args[2:])
	case "canon":
		err = cmdCanon(os.Stdin, os.Stdout)
	case "-h", "--help", "help":
		usage(os.Stdout)
	default:
		usage(os.Stderr)
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}

func cmdCases(w io.Writer) {
	for _, mode := range []string{modeS1, modeS2} {
		fmt.Fprintf(w, "mode %s\n", mode)
		for _, c := range caseDefs {
			if c.mode == mode {
				fmt.Fprintf(w, "  %-15s serves: %s\n  %-15s expect: %s\n", c.name, c.what, "", c.expect)
			}
		}
	}
}

func selfSHA256() string {
	exe, err := os.Executable()
	if err != nil {
		return ""
	}
	f, err := os.Open(exe)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	mode := fs.String("mode", "", "s1 (rogue appliance without the box key) or s2 (fake appliance with its own test bundle)")
	realBundle := fs.String("real-bundle", "", "s1: folder with the REAL appliance's ca.crt and box-public-key.pem (public files; on the PC: C:\\Program Files\\AI-SWG)")
	testBundle := fs.String("test-bundle", "", "s2: folder the stub writes its own test bundle into (ca.crt, box-public-key.pem)")
	first := fs.String("case", caseBaseline, "case to start with")
	logPath := fs.String("log", "", "JSONL evidence log (default f002-rogue-<mode>.jsonl in the current folder; appended)")
	allowSections := fs.Bool("allow-sections-http", false, "s1: allow the sections-http case (read the README first)")
	httpPort := fs.Int("http-port", defHTTP, "127.0.0.1 port of the HTTP (enrolment) listener")
	httpsPort := fs.Int("https-port", defHTTPS, "127.0.0.1 port of the HTTPS listener")
	otherPort := fs.Int("other-port", defOtherCA, "127.0.0.1 port of the second-CA HTTPS listener (s2)")
	decoyPort := fs.Int("decoy-port", defDecoy, "127.0.0.1 port of the decoy HTTP listener")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if *mode != modeS1 && *mode != modeS2 {
		return fmt.Errorf("-mode must be s1 or s2")
	}
	for _, p := range []int{*httpPort, *httpsPort, *otherPort, *decoyPort} {
		if p == 8080 {
			return fmt.Errorf("port 8080 cannot be used: the agent refuses it as a control-plane port")
		}
	}

	b := &builder{mode: *mode, goos: runtime.GOOS, allowSectionsHTTP: *allowSections,
		ports: map[string]int{lnHTTP: *httpPort, lnHTTPS: *httpsPort, lnOtherCA: *otherPort, lnDecoy: *decoyPort}}
	var other *appliance
	var err error
	realCA, realBox := "", ""
	switch *mode {
	case modeS1:
		if *realBundle == "" || *testBundle != "" {
			return fmt.Errorf("mode s1 takes -real-bundle DIR (and no -test-bundle)")
		}
		if realCA, realBox, err = bundleFingerprints(*realBundle); err != nil {
			return fmt.Errorf("real bundle: %w", err)
		}
		if b.app, err = newAppliance("F002 rogue stub CA (attacker, delete me)"); err != nil {
			return err
		}
	case modeS2:
		if *testBundle == "" || *realBundle != "" || *allowSections {
			return fmt.Errorf("mode s2 takes -test-bundle DIR (and neither -real-bundle nor -allow-sections-http)")
		}
		if b.app, err = newAppliance("F002 stub test appliance CA (delete me)"); err != nil {
			return err
		}
		if other, err = newAppliance("F002 stub second CA (delete me)"); err != nil {
			return err
		}
	}
	if err := b.selectable(*first); err != nil {
		return err
	}

	if *logPath == "" {
		*logPath = "f002-rogue-" + *mode + ".jsonl"
	}
	f, err := os.OpenFile(*logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	lg := &jsonl{f: f}

	s := newStub(b, lg, os.Stdout, *first)
	s.realCA, s.realBx = realCA, realBox
	run, err := s.start(other)
	if err != nil {
		return err
	}
	defer run.close()
	if *mode == modeS2 {
		if err := writeBundle(*testBundle, b.app, other); err != nil {
			return fmt.Errorf("test bundle: %w", err)
		}
		defer removeBundle(*testBundle)
	}

	start := map[string]any{"event": "start", "mode": *mode, "case": *first, "goos": runtime.GOOS,
		"listeners": run.addrs, "stub_sha256": selfSHA256(), "stub_ca_sha256": b.app.caSHA256,
		"stub_box_key_sha256": b.app.boxSHA256, "stub_ca_sha1_thumbprint": b.app.caSHA1}
	if *mode == modeS1 {
		start["real_ca_sha256"], start["real_box_key_sha256"] = realCA, realBox
	} else {
		start["other_ca_sha1_thumbprint"] = other.caSHA1
		start["test_bundle"] = *testBundle
	}
	lg.write(start)

	fmt.Printf("f002-rogue mode %s, case %s, log %s\n", *mode, *first, *logPath)
	names := make([]string, 0, len(run.addrs))
	for name := range run.addrs {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("  listening %-15s %s\n", name, run.addrs[name])
	}
	if *mode == modeS1 {
		fmt.Printf("  real bundle fingerprints: ca %s  box key %s\n", realCA, realBox)
		fmt.Println("  BEFORE any ca-* case: PILOT_CA_CERT must NOT be set in the agent's window (README).")
	} else {
		fmt.Printf("  test bundle written to %s (read-only files, removed when the stub stops)\n", *testBundle)
		fmt.Printf("  test CA SHA-1 thumbprint %s  (must never appear in a root store)\n", b.app.caSHA1)
		fmt.Println("  A new run is a new test appliance: use a fresh scratch state folder and enrol again.")
	}
	fmt.Println("  Stop with Ctrl+C.")

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, os.Interrupt, syscall.SIGTERM)
	<-sig
	lg.write(map[string]any{"event": "stop"})
	fmt.Println("f002-rogue stopped")
	return nil
}

func cmdCase(args []string) error {
	fs := flag.NewFlagSet("case", flag.ContinueOnError)
	httpPort := fs.Int("http-port", defHTTP, "127.0.0.1 port of the running stub's HTTP listener")
	// Accept `case NAME` and `case NAME -http-port N`.
	name := ""
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		name, args = args[0], args[1:]
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if name == "" && fs.NArg() == 1 {
		name = fs.Arg(0)
	}
	if name == "" {
		return fmt.Errorf("usage: f002-rogue case NAME [-http-port N]")
	}
	host := fmt.Sprintf("%s:%d", loopback, *httpPort)
	body, _ := json.Marshal(map[string]string{"case": name})
	req, err := http.NewRequest(http.MethodPost, "http://"+host+"/_stub/case", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("X-F002-Stub", "1")
	req.Header.Set("Content-Type", "application/json")
	// Never through a proxy: the PC under test has one configured.
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("is the stub running? %w", err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<16)).Decode(&out)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%v", out["detail"])
	}
	mode, _ := out["mode"].(string)
	fmt.Printf("case %v -> %s (mode %s)\n", out["from"], name, mode)
	if c, ok := findCase(mode, name); ok {
		fmt.Printf("  serves: %s\n  expect: %s\n", c.what, c.expect)
	}
	return nil
}

func cmdMkBundle(args []string) error {
	fs := flag.NewFlagSet("mkbundle", flag.ContinueOnError)
	out := fs.String("out", "", "folder to write ca.crt and box-public-key.pem into")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return fmt.Errorf("usage: f002-rogue mkbundle -out DIR")
	}
	a, err := newAppliance("F002 rehearsal stand-in appliance CA (delete me)")
	if err != nil {
		return err
	}
	if err := writeBundle(*out, a, nil); err != nil {
		return err
	}
	// The private halves are dropped here: like the real appliance's, the stub never has them.
	fmt.Printf("stand-in bundle in %s: ca %s  box key %s\n", filepath.Clean(*out), a.caSHA256, a.boxSHA256)
	return nil
}

// cmdCanon prints, for each JSON line {"kind":"software|trust|control_plane", ...}, the hex of the
// bytes the stub would sign. A throwaway test next to the agent's own pin package compares them
// with pin.SoftwareMessage / TrustMessage / ControlPlaneMessage (README, "Signed bytes").
func cmdCanon(in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	w := bufio.NewWriter(out)
	defer w.Flush()
	for sc.Scan() {
		var q struct {
			Kind    string   `json:"kind"`
			Name    string   `json:"name"`
			Version string   `json:"version"`
			URL     string   `json:"url"`
			SHA256  string   `json:"sha256"`
			Args    []string `json:"args"`
			PEM     string   `json:"pem"`
		}
		if err := json.Unmarshal(sc.Bytes(), &q); err != nil {
			return err
		}
		var msg []byte
		switch q.Kind {
		case "software":
			msg = softwareMessage(q.Name, q.Version, q.URL, q.SHA256, q.Args)
		case "trust":
			msg = trustMessage(q.PEM)
		case "control_plane":
			msg = controlPlaneMessage(q.URL)
		default:
			return fmt.Errorf("unknown kind %q", q.Kind)
		}
		fmt.Fprintln(w, hex.EncodeToString(msg))
	}
	return sc.Err()
}

// cmdSummary reads an evidence log and prints, per case, what the agent did.
func cmdSummary(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("summary", flag.ContinueOnError)
	logPath := fs.String("log", "", "JSONL evidence log written by serve")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *logPath == "" {
		return fmt.Errorf("usage: f002-rogue summary -log FILE")
	}
	f, err := os.Open(*logPath)
	if err != nil {
		return err
	}
	defer f.Close()
	type row struct {
		requests, acks, enrols int
		refused, rejected      map[string]bool
		pins, drifts, alerts   map[string]bool
		tlsErrors              int
	}
	rows := map[string]*row{}
	var order []string
	get := func(name string) *row {
		if r, ok := rows[name]; ok {
			return r
		}
		r := &row{refused: map[string]bool{}, rejected: map[string]bool{}, pins: map[string]bool{}, drifts: map[string]bool{}, alerts: map[string]bool{}}
		rows[name] = r
		order = append(order, name)
		return r
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4<<20), 4<<20)
	for sc.Scan() {
		var rec map[string]any
		if json.Unmarshal(sc.Bytes(), &rec) != nil {
			continue
		}
		name, _ := rec["case"].(string)
		switch rec["event"] {
		case "start":
			fmt.Fprintf(out, "run: mode=%v goos=%v stub_sha256=%v\n", rec["mode"], rec["goos"], rec["stub_sha256"])
		case "server_error":
			get(name).tlsErrors++
		case "request":
			r := get(name)
			r.requests++
			if a, ok := rec["alert"].(string); ok {
				r.alerts[a] = true
			}
			if rec["path"] == "/pilot/enroll" {
				r.enrols++
			}
			if ack, ok := rec["ack"].(map[string]any); ok {
				r.acks++
				if list, ok := ack["refused"].([]any); ok {
					for _, c := range list {
						r.refused[fmt.Sprint(c)] = true
					}
				}
				r.rejected[fmt.Sprint(ack["control_plane_url_rejected"] == true)] = true
				r.pins[fmt.Sprint(ack["appliance_pin"])] = true
				if d, _ := ack["last_drift"].(string); d != "" {
					r.drifts[d] = true
				}
			}
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	set := func(m map[string]bool) string {
		if len(m) == 0 {
			return "-"
		}
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return strings.Join(keys, ",")
	}
	for _, name := range order {
		r := rows[name]
		fmt.Fprintf(out, "case %-15s requests=%d enrols=%d acks=%d refused=%s control_plane_url_rejected=%s appliance_pin=%s last_drift=%s tls_errors=%d alerts=%s\n",
			name, r.requests, r.enrols, r.acks, set(r.refused), set(r.rejected), set(r.pins), set(r.drifts), r.tlsErrors, set(r.alerts))
	}
	return nil
}
