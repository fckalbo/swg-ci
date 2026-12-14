// Command amastan-support-menu is the vendor support menu: the login shell and
// sshd ForceCommand of amastan-support during a break-glass window (internal/support).
package main

import (
	"os"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/support"
)

func main() {
	os.Exit(support.Main())
}
