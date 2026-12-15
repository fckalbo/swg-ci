package main

import (
	"encoding/json"
	"fmt"
	"os"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

func runDiskEnrolStep(step string) int {
	_ = os.Setenv("AMASTAN_PRIV_INVOKED", "1")
	r := diskencrypt.Runner{
		ScriptPath: diskencrypt.ResolveScriptPath(false, diskencrypt.HostIsLabAppliance()),
	}
	if err := diskencrypt.RunEnrolStep(r, step); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}

func runDiskStatus() int {
	st, err := diskencrypt.LoadState("")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(diskencrypt.FromStateRoot(st, "")); err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	return 0
}
