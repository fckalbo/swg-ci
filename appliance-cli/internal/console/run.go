package console

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/sessionlock"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
	"github.com/mattn/go-isatty"
)

const defaultRefresh = 10 * time.Second

// Options configures the console command.
type Options struct {
	Root      string
	StateDir  string
	Lang      ui.Lang
	Once      bool
	Refresh   time.Duration
	ColorMode ui.ColorMode
}

// Run executes `amastan console`.
func Run(args []string, stdout, stderr io.Writer) int {
	opts, err := parseArgs(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	deps := DefaultDependencies()
	ctx := CollectContext(opts.Root, opts.StateDir, deps, nil)

	cat, err := ui.LoadCatalog(opts.Lang)
	if err != nil {
		fmt.Fprintf(stderr, "console: language catalog: %v\n", err)
		return 2
	}

	if opts.Once || !isInteractive(stdout) {
		theme := ui.NewThemeForMode(opts.ColorMode)
		_, _ = fmt.Fprint(stdout, RenderScreen(theme, cat, ctx, ViewState{
			Page: PageHome, Selected: 1,
			Lock: sessionlock.DisplaySnapshot{Locked: true},
		}))
		_, _ = fmt.Fprint(stdout, "\n")
		return 0
	}

	m := newModel(opts, cat, ctx, deps)
	if code, runErr := runInteractive(m, stdout); runErr != nil {
		fmt.Fprintf(stderr, "console: %v\n", runErr)
		return code
	}
	return 0
}

func parseArgs(args []string, stderr io.Writer) (Options, error) {
	fs := flag.NewFlagSet("console", flag.ContinueOnError)
	fs.SetOutput(stderr)
	root := fs.String("root", selftest.DefaultInstallRoot(), "project directory")
	stateDir := fs.String("state-dir", "", "self-test state directory (default depends on installation)")
	lang := fs.String("lang", envOr("AMASTAN_LANG", "en"), "UI language (en or fr)")
	once := fs.Bool("once", false, "render one screen and exit (non-interactive)")
	refreshSec := fs.Int("refresh", int(defaultRefresh.Seconds()), "home screen status refresh interval in seconds")
	noColor := fs.Bool("no-color", false, "disable colour output")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "Usage: amastan console [--once] [--no-color] [--root DIR] [--state-dir DIR] [--lang en|fr] [--refresh SEC]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return Options{}, err
	}
	if fs.NArg() != 0 {
		fmt.Fprintf(stderr, "console: unexpected argument %q\n", fs.Arg(0))
		fs.Usage()
		return Options{}, errUsage
	}
	mode := ui.DetectColorMode()
	if *noColor {
		mode = ui.ColorNone
	}
	refresh := time.Duration(*refreshSec) * time.Second
	if refresh < time.Second {
		refresh = time.Second
	}
	return Options{
		Root:      *root,
		StateDir:  *stateDir,
		Lang:      ui.ParseLang(*lang),
		Once:      *once,
		Refresh:   refresh,
		ColorMode: mode,
	}, nil
}

var errUsage = errors.New("usage")

func isInteractive(stdout io.Writer) bool {
	if opts, ok := stdout.(*os.File); ok {
		return isatty.IsTerminal(opts.Fd())
	}
	return false
}

func envOr(key, fallback string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return fallback
}
