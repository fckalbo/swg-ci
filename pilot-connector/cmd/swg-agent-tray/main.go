// Thin tray UI — health display only; reconcile runs in swg-agent service.
package main

import (
	"fmt"
	"os"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/tray"
)

func main() {
	if err := tray.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "ERROR:", err)
		os.Exit(1)
	}
}
