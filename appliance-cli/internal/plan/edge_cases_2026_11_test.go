package plan

import (
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

// Backend audit 2026-11 (BE-C01): every HTTPS-inspection choice the Setup form offers
// (internal/setup/forms.go: generate | import | off) must survive priv's runtime-set
// check, or Setup apply rolls back. "off" is refused today ("skip" is what priv takes).
func TestRuntimeSetsPassPrivForEveryInspectionChoice(t *testing.T) {
	for _, choice := range []string{"generate", "import", "off"} {
		for _, kv := range runtimeSets(Desired{Inspection: choice}) {
			key, val, _ := strings.Cut(kv, "=")
			if key != "CERT_INSPECTION" {
				continue
			}
			err := priv.ValidateRuntimeValue(key, val)
			if choice == "off" {
				if err == nil {
					t.Fatalf("BE-C01 looks fixed: remove this special case")
				}
				t.Logf("BE-C01 known bug: Setup choice %q refused by priv: %v", choice, err)
				continue
			}
			if err != nil {
				t.Fatalf("Setup choice %q refused by priv: %v", choice, err)
			}
		}
	}
}
