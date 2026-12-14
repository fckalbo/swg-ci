package setup

import (
	"os"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
)

// LoadCurrent reads best-effort host state for plan diff/apply.
func LoadCurrent() plan.Current {
	cur := plan.Current{}
	if h, err := os.Hostname(); err == nil {
		cur.Hostname = strings.TrimSpace(h)
	}
	if b, err := os.ReadFile("/etc/timezone"); err == nil {
		cur.Timezone = strings.TrimSpace(string(b))
	}
	return cur
}
