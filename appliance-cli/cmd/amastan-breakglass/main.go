// Command amastan-breakglass manages vendor-signed support SSH windows (BG1).
package main

import (
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/breakglass"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/support"
	"github.com/spf13/cobra"
)

func main() {
	breakglass.SanitizeProcessEnv()
	os.Exit(run())
}

func run() int {
	root := &cobra.Command{
		Use:           "amastan-breakglass",
		Short:         "Install and manage Amastan support breakglass SSH access",
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.AddCommand(cmdInstall(), cmdInstallUSB(), cmdSupport(), cmdStatus(), cmdRevoke(), cmdExpireCheck())
	if err := root.Execute(); err != nil {
		return 1
	}
	return 0
}

func cmdInstall() *cobra.Command {
	return &cobra.Command{
		Use:   "install <bundle.json>",
		Short: "Verify and activate a signed breakglass bundle",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := breakglass.InstallBundle(args[0], time.Now()); err != nil {
				fmt.Fprintln(os.Stderr, breakglass.Describe(err))
				return err
			}
			fmt.Println("breakglass installed")
			return nil
		},
	}
}

func cmdInstallUSB() *cobra.Command {
	return &cobra.Command{
		Use:   "install-usb",
		Short: "Install the signed bundle (<name>.json + <name>.sig) from a USB stick",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := breakglass.InstallFromUSB(time.Now()); err != nil {
				fmt.Fprintln(os.Stderr, breakglass.Describe(err))
				return err
			}
			fmt.Println("breakglass installed")
			return nil
		},
	}
}

func cmdStatus() *cobra.Command {
	var asJSON bool
	c := &cobra.Command{
		Use:   "status",
		Short: "Show active window and recent audit events",
		RunE: func(cmd *cobra.Command, args []string) error {
			rep, err := breakglass.BuildStatus(time.Now())
			if err != nil {
				return err
			}
			if asJSON {
				enc := json.NewEncoder(os.Stdout)
				enc.SetIndent("", "  ")
				return enc.Encode(rep)
			}
			fmt.Print(breakglass.FormatStatusText(rep))
			return nil
		},
	}
	c.Flags().BoolVar(&asJSON, "json", false, "print JSON")
	return c
}

func cmdRevoke() *cobra.Command {
	return &cobra.Command{
		Use:   "revoke",
		Short: "Revoke active breakglass access immediately",
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := breakglass.Revoke(); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return err
			}
			fmt.Println("breakglass revoked")
			return nil
		},
	}
}

func cmdExpireCheck() *cobra.Command {
	var boot bool
	c := &cobra.Command{
		Use:   "expire-check",
		Short: "Close breakglass if the window ended (boot/timer)",
		RunE: func(cmd *cobra.Command, args []string) error {
			check := breakglass.ExpireCheck
			if boot {
				check = breakglass.BootCheck
			}
			if err := check(time.Now()); err != nil {
				fmt.Fprintln(os.Stderr, err)
				return err
			}
			return nil
		},
	}
	c.Flags().BoolVar(&boot, "boot", false, "boot check: also restart SSH for a window that is still open")
	return c
}

// cmdSupport runs one support menu action as root (sudo from amastan-support-menu).
func cmdSupport() *cobra.Command {
	return &cobra.Command{
		Use:                "support <action> [arg]",
		Short:              "Run one support menu action (only while a window is open; audited)",
		Args:               cobra.MinimumNArgs(1), // Run validates (and records refusals)
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := support.DefaultRoot().Run(args, os.Stdout); err != nil {
				fmt.Fprintln(os.Stderr, "amastan support:", err)
				return err
			}
			return nil
		},
	}
}
