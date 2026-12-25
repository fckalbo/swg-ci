package setup

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/answers"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	"github.com/mattn/go-isatty"
)

// Options configures a setup run (UI only — slice D-7).
type Options struct {
	ColorMode ui.ColorMode
	GlyphUTF8 bool
	Lang      ui.Lang
	Once      bool
	Step      int
}

// Run executes amastan setup (steps 1–13 UI + validators only).
func Run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("setup", flag.ExitOnError)
	once := fs.Bool("once", false, "render one screen and exit (no TTY)")
	step := fs.Int("step", 0, "step index 0–12 for --once")
	lang := fs.String("lang", "en", "catalog language en|fr")
	noColor := fs.Bool("no-color", false, "disable colours")
	from := fs.String("from", "", "answers.yaml (validate; with --apply, privileged helper)")
	dryRun := fs.Bool("dry-run", false, "print Plan() diffs; never apply")
	apply := fs.Bool("apply", false, "call Apply() via amastan-priv (requires --from and --confirm)")
	confirm := fs.Bool("confirm", false, "required with --apply")
	_ = fs.Parse(args)

	mode := ui.DetectColorMode()
	if *noColor {
		mode = ui.ColorNone
	}
	glyphUTF8 := ui.DetectGlyphUTF8()
	catLang := ui.ParseLang(*lang)
	cat, err := ui.LoadCatalog(catLang)
	if err != nil {
		fmt.Fprintf(stderr, "setup: %v\n", err)
		return 3
	}

	hw, err := (HostDetector{}).Detect()
	if err != nil {
		fmt.Fprintf(stderr, "setup: hardware detection: %v\n", err)
		return 3
	}
	d := FreshDraft(hw, catLang)
	idx := BestPackIndex(hw)
	packs := Packs()
	if idx >= 0 && idx < len(packs) {
		d.Pack = packs[idx].ID
		d.Layout = SuggestLayout(hw, packs[idx].ID)
	}
	applyEditionPreset(&d, hw)
	opts := Options{
		ColorMode: mode,
		GlyphUTF8: glyphUTF8,
		Lang:      catLang,
		Once:      *once,
		Step:      *step,
	}

	if *from != "" {
		return runFromAnswers(*from, *dryRun, *apply, *confirm, hw, stdout, stderr)
	}
	if *dryRun || *apply {
		fmt.Fprintln(stderr, "setup: --dry-run and --apply require --from answers.yaml")
		return 2
	}

	if opts.Once {
		if *step < StepWelcome || *step > LastImplementedStep {
			fmt.Fprintf(stderr, "setup: --step must be 0–%d\n", LastImplementedStep)
			return 2
		}
		vs := DefaultView(*step)
		theme := ui.NewThemeForModeGlyphs(opts.ColorMode, opts.GlyphUTF8)
		_, _ = fmt.Fprint(stdout, Render(theme, cat, hw, d, vs))
		return 0
	}

	if f, ok := stdout.(*os.File); !ok || !isatty.IsTerminal(f.Fd()) {
		_, _ = fmt.Fprintln(stderr, cat.T("setup.not_implemented"))
		return 2
	}

	return runInteractive(opts, cat, hw, stdout, stderr)
}

func runFromAnswers(path string, dryRun, apply, confirm bool, hw Hardware, stdout, stderr io.Writer) int {
	if dryRun && apply {
		fmt.Fprintln(stderr, "setup: --dry-run and --apply cannot be combined")
		return 2
	}
	f, paths, err := answers.Load(path)
	if err != nil {
		fmt.Fprintf(stderr, "setup: %v\n", err)
		return 2
	}
	d := DraftFromAnswers(f, hw)
	if notice := AnswersIgnoredNotice(f); notice != "" {
		fmt.Fprintln(stderr, notice)
	}
	issues := append(ValidateAnswersNetworkFlags(f), validateAnswersDraft(d, false)...)
	msg := formatAnswerIssues(issues)
	if len(issues) > 0 {
		fmt.Fprint(stderr, msg)
		return 1
	}
	desired := DesiredFromDraft(d)
	cur := LoadCurrent()
	if dryRun {
		fmt.Fprint(stdout, plan.All(cur, desired))
		return 0
	}
	if apply {
		if !confirm {
			fmt.Fprintln(stderr, "setup: applying is a deploy; re-run with --apply --confirm")
			return 2
		}
		cleanup, err := ApplyPasswordFiles(&d, AnswerPaths{
			AdminPasswordFile:   paths.AdminPasswordFile,
			ConsolePasswordFile: paths.ConsolePasswordFile,
		})
		defer cleanup()
		if err != nil {
			fmt.Fprintf(stderr, "setup: %v\n", err)
			return 1
		}
		issues = validateAnswersDraft(d, true)
		if len(issues) > 0 {
			fmt.Fprint(stderr, formatAnswerIssues(issues))
			return 1
		}
		if !DraftReadyForApply(d) {
			fmt.Fprintln(stderr, "setup: draft is incomplete — fix validation errors before apply")
			return 1
		}
		if diskencrypt.HostIsLabAppliance() {
			fmt.Fprintln(stderr, "setup: refusing live apply on lab appliance (use answers validation only)")
			return 2
		}
		var runner plan.Runner
		dryRecord := false
		if diskencrypt.TestEnvValue("AMASTAN_SETUP_APPLY_FAKE") == "1" && diskencrypt.TestOverridesActive() {
			runner = &plan.FakeRunner{}
			dryRecord = true
		} else {
			execRunner, err := plan.NewExecRunner()
			if err != nil {
				fmt.Fprintf(stderr, "setup: %v\n", err)
				return 1
			}
			runner = execRunner
		}
		if plan.NetworkChanged(cur, desired) {
			fmt.Fprintln(stdout, "setup: network will be (re)applied (current netplan is not observed on this host)")
		}
		res, err := FullApply(d, cur, ApplyConfig{
			Stdout:        stdout,
			Stderr:        stderr,
			Runner:        runner,
			FakeRecord:    dryRecord,
			AdminPassword: d.Accounts.AdminPassword,
		})
		if err != nil {
			fmt.Fprintf(stderr, "setup: apply failed: %v\n", err)
			msg := err.Error()
			if strings.Contains(msg, "rollback incomplete") || strings.Contains(msg, "still changed") {
				fmt.Fprintln(stderr, "setup: rollback did not fully restore the host; check /var/log/amastan/priv.log and fix remaining changes manually")
			}
			return 1
		}
		if dryRecord {
			fmt.Fprintf(stdout, "recorded %d priv verbs (dry-run fixture — stack not started)\n%s\n", len(res.Verbs), res.StackDetail)
		} else {
			fmt.Fprintf(stdout, "setup apply finished: %d host verbs; stack: %s\n", len(res.Verbs), res.StackDetail)
			if !res.StackActive {
				fmt.Fprintln(stderr, "setup: stack is not active — see systemctl status amastan-stack.service")
				return 1
			}
		}
		return 0
	}
	fmt.Fprint(stdout, msg+"\n")
	return 0
}
