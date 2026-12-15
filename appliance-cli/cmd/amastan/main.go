// Command amastan is the appliance CLI (doc 24 Phase D).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/adminui"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/backup"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/console"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/setup"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/stackenv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/status"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/update"
	"github.com/spf13/cobra"
)

const usage = `amastan — Amastan AI Secure Web Gateway appliance

Usage:
  amastan status [--json] [--root DIR] [--state-dir DIR]
  amastan selftest [--json] [--state-dir DIR] [--root DIR] [--sidecar NAME] [--no-save]
  amastan console [--once] [--no-color] [--root DIR] [--state-dir DIR] [--lang en|fr] [--refresh SEC]
  amastan setup [--once] [--step N] [--lang en|fr] [--no-color] [--from FILE] [--dry-run|--apply --confirm]
  amastan admin-ui show
  amastan admin-ui set --scheme https --confirm
  amastan admin-ui hatch --hours N
  amastan admin-ui name [NAME | --clear]
  amastan modules show
  amastan modules on|off ai_guard [--yes]
  amastan disk status [--json] [--root DIR]
  amastan backup create|list|verify FILE|restore FILE [--confirm]
  amastan tasks [--json] [--state running|waiting|failed|done|cancelled] [--since 24h|7d|30d] [--mine]
  amastan tasks show <id> [--json]
  amastan tasks follow <id>
  amastan update status|verify PATH|apply PATH|rollback [--json]
  amastan help
`

func main() {
	os.Exit(execute(os.Args[1:], os.Stdout, os.Stderr))
}

func execute(args []string, stdout, stderr io.Writer) int {
	if len(args) == 1 && args[0] == "--print-priv-path" {
		_, _ = fmt.Fprintln(stdout, diskencrypt.DefaultPrivBin)
		return 0
	}
	exitCode := 0
	root := &cobra.Command{
		Use:               "amastan",
		SilenceErrors:     true,
		SilenceUsage:      true,
		DisableAutoGenTag: true,
		CompletionOptions: cobra.CompletionOptions{DisableDefaultCmd: true},
		RunE: func(cmd *cobra.Command, _ []string) error {
			_, _ = fmt.Fprint(stdout, usage)
			return errNoCommand
		},
	}
	root.SetArgs(args)
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.SetHelpFunc(func(_ *cobra.Command, _ []string) {
		_, _ = fmt.Fprint(stdout, usage)
	})
	root.SetHelpCommand(&cobra.Command{
		Use:                "help",
		Short:              "Show help",
		DisableFlagParsing: true,
		Run: func(cmd *cobra.Command, _ []string) {
			_, _ = fmt.Fprint(cmd.OutOrStdout(), usage)
		},
	})

	statusCommand := &cobra.Command{
		Use:                "status",
		Short:              "Show read-only appliance status",
		DisableFlagParsing: true,
		Run: func(cmd *cobra.Command, args []string) {
			exitCode = status.Run(args, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	setupCommand := &cobra.Command{
		Use:                "setup",
		Short:              "Setup wizard (apply via amastan-priv; --apply --confirm)",
		DisableFlagParsing: true,
		Run: func(cmd *cobra.Command, args []string) {
			exitCode = setup.Run(args, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	selftestCommand := &cobra.Command{
		Use:                "selftest",
		Short:              "Run appliance self-tests",
		DisableFlagParsing: true,
		Run: func(_ *cobra.Command, args []string) {
			exitCode = runSelftest(args)
		},
	}
	consoleCommand := &cobra.Command{
		Use:                "console",
		Short:              "Amastan console (read-only home in slice D-4)",
		DisableFlagParsing: true,
		Run: func(cmd *cobra.Command, args []string) {
			exitCode = console.Run(args, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	var setScheme string
	var setConfirm bool
	var hatchHours float64
	adminUI := &cobra.Command{
		Use:   "admin-ui",
		Short: "Show or set Admin UI HTTPS scheme (same API as Settings › Remote access)",
	}
	adminUIShow := &cobra.Command{
		Use:   "show",
		Short: "GET /admin/preferences/admin-ui",
		Run: func(cmd *cobra.Command, _ []string) {
			exitCode = adminui.Show(adminui.Options{Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr()})
		},
	}
	adminUISet := &cobra.Command{
		Use:   "set",
		Short: "PUT Admin UI scheme (https only; HTTP is the timed hatch)",
		Run: func(cmd *cobra.Command, _ []string) {
			exitCode = adminui.SetHTTPS(adminui.Options{
				Scheme:  setScheme,
				Confirm: setConfirm,
				Stdout:  cmd.OutOrStdout(),
				Stderr:  cmd.ErrOrStderr(),
			})
		},
	}
	adminUISet.Flags().StringVar(&setScheme, "scheme", "", "https (required)")
	adminUISet.Flags().BoolVar(&setConfirm, "confirm", false, "required: this is a deploy")
	_ = adminUISet.MarkFlagRequired("scheme")
	_ = adminUISet.MarkFlagRequired("confirm")
	adminUIHatch := &cobra.Command{
		Use:   "hatch",
		Short: "Allow HTTP login for N hours while HTTPS stays on",
		Run: func(cmd *cobra.Command, _ []string) {
			exitCode = adminui.Hatch(adminui.Options{
				Hours:  hatchHours,
				Stdout: cmd.OutOrStdout(),
				Stderr: cmd.ErrOrStderr(),
			})
		},
	}
	adminUIHatch.Flags().Float64Var(&hatchHours, "hours", 0, "0.25–24")
	_ = adminUIHatch.MarkFlagRequired("hours")
	var clearName bool
	adminUIName := &cobra.Command{
		Use:   "name [NAME]",
		Short: "Show or change the Admin UI name (empty: the management IP); restarts the stack",
		Args:  cobra.MaximumNArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			exitCode = runAdminUIName(args, clearName, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	adminUIName.Flags().BoolVar(&clearName, "clear", false, "remove the name; the Admin UI answers on the management IP")
	adminUI.AddCommand(adminUIShow, adminUISet, adminUIHatch, adminUIName)
	diskCommand := &cobra.Command{
		Use:                "disk",
		Short:              "Disk encryption status (read-only)",
		DisableFlagParsing: true,
		Run: func(cmd *cobra.Command, args []string) {
			exitCode = diskencrypt.RunDiskCLI(args, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	var modulesYes bool
	modulesCommand := &cobra.Command{
		Use:   "modules",
		Short: "Show the module set, or switch ai_guard on or off (Community pack)",
		RunE: func(*cobra.Command, []string) error {
			return errors.New("modules needs show, on ai_guard or off ai_guard")
		},
	}
	modulesShow := &cobra.Command{
		Use:   "show",
		Short: "Print the pack, the resolved module list and whether ai_guard is on",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			exitCode = runModules(stackenv.InstallRoot(), "show", "", false, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	modulesSwitch := func(verb string) *cobra.Command {
		c := &cobra.Command{
			Use:   verb + " ID",
			Short: "Turn a module " + verb + " (only ai_guard); restarts the stack",
			Args:  cobra.ExactArgs(1),
			Run: func(cmd *cobra.Command, args []string) {
				exitCode = runModules(stackenv.InstallRoot(), verb, args[0], modulesYes, cmd.OutOrStdout(), cmd.ErrOrStderr())
			},
		}
		c.Flags().BoolVar(&modulesYes, "yes", false, "do not ask for confirmation")
		return c
	}
	modulesCommand.AddCommand(modulesShow, modulesSwitch("on"), modulesSwitch("off"))
	var backupConfirm bool
	backupCommand := &cobra.Command{
		Use:   "backup",
		Short: "Create, list, verify, or restore a configuration backup (sidecar API; token from env)",
		RunE: func(*cobra.Command, []string) error {
			return errors.New("backup needs create, list, verify FILE, or restore FILE [--confirm]")
		},
	}
	backupCreate := &cobra.Command{
		Use:   "create",
		Short: "POST /api/backup/create",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			exitCode = backup.Create(backup.Options{Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr()})
		},
	}
	backupList := &cobra.Command{
		Use:   "list",
		Short: "GET /api/backups",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			exitCode = backup.List(backup.Options{Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr()})
		},
	}
	backupVerify := &cobra.Command{
		Use:   "verify FILE",
		Short: "POST /api/backup/verify",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			exitCode = backup.Verify(backup.Options{Stdout: cmd.OutOrStdout(), Stderr: cmd.ErrOrStderr()}, args[0])
		},
	}
	backupRestore := &cobra.Command{
		Use:   "restore FILE",
		Short: "POST /api/backup/restore (destructive; requires --confirm)",
		Args:  cobra.ExactArgs(1),
		Run: func(cmd *cobra.Command, args []string) {
			exitCode = backup.Restore(backup.Options{
				Confirm: backupConfirm,
				Stdout:  cmd.OutOrStdout(),
				Stderr:  cmd.ErrOrStderr(),
			}, args[0])
		},
	}
	backupRestore.Flags().BoolVar(&backupConfirm, "confirm", false, "required: restore overwrites Redis policy keys")
	backupCommand.AddCommand(backupCreate, backupList, backupVerify, backupRestore)
	updateCommand := &cobra.Command{
		Use:                "update",
		Short:              "Verify, apply, or roll back a signed offline update (superadmin / console)",
		DisableFlagParsing: true,
		Run: func(cmd *cobra.Command, args []string) {
			exitCode = update.RunCLI(args, cmd.OutOrStdout(), cmd.ErrOrStderr())
		},
	}
	root.AddCommand(modulesCommand, statusCommand, selftestCommand, consoleCommand, setupCommand, adminUI, diskCommand, backupCommand, updateCommand)
	addTasksCommand(root, func(code int) { exitCode = code })

	err := root.Execute()
	if err == nil {
		return exitCode
	}
	if err == errNoCommand {
		return 2
	}
	if len(args) > 0 && args[0] != "help" && args[0] != "-h" && args[0] != "--help" &&
		args[0] != "status" && args[0] != "selftest" && args[0] != "console" && args[0] != "setup" &&
		args[0] != "admin-ui" && args[0] != "disk" && args[0] != "modules" && args[0] != "backup" && args[0] != "tasks" &&
		args[0] != "update" {
		_, _ = fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
	_, _ = fmt.Fprintln(stderr, err)
	if len(args) > 0 && args[0] == "modules" {
		_, _ = fmt.Fprint(stderr, "\n", usage)
	}
	return 2
}

var errNoCommand = errors.New("no command")

func runSelftest(args []string) int {
	fs := flag.NewFlagSet("selftest", flag.ExitOnError)
	asJSON := fs.Bool("json", false, "print the report as JSON")
	root := fs.String("root", selftest.DefaultInstallRoot(), "project directory")
	stateDir := fs.String("state-dir", "", "where last.json and history/ go (default /var/lib/amastan/selftest, or <root>/var/selftest when not root)")
	sidecar := fs.String("sidecar", "", "sidecar container for in-app checks")
	noSave := fs.Bool("no-save", false, "do not write last.json / history")
	_ = fs.Parse(args)

	rep, saveErr := selftest.RunAppliance(selftest.RunOptions{
		Root: *root, StateDir: *stateDir, Sidecar: *sidecar, NoSave: *noSave,
	})
	if saveErr != nil {
		dir := *stateDir
		if dir == "" {
			dir = selftest.DefaultStateDir(*root)
		}
		fmt.Fprintf(os.Stderr, "warning: report not saved to %s: %v\n", dir, saveErr)
	}
	if *asJSON {
		_ = json.NewEncoder(os.Stdout).Encode(rep)
	} else {
		fmt.Print(selftest.Table(rep))
	}
	if rep.Summary[selftest.Fail] > 0 {
		return 1
	}
	return 0
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}
