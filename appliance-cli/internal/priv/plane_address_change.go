package priv

import (
	"fmt"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
)

// RefusePlaneAddressChange enforces post-Setup plane role rules for change-*-address
// (F-110 / W3-N-r2 / W3-N-r4): management and data never collapse, and in isolated
// mode an address already bound on the other plane's NIC is refused. NICs and mode
// come from the applied netplan (fail closed when unreadable).
func RefusePlaneAddressChange(plane, cidr string) error {
	plane = strings.TrimSpace(plane)
	if plane != "mgmt" && plane != "data" {
		return fmt.Errorf("plane must be mgmt or data")
	}
	if err := ValidatePlaneAddressCIDR(cidr); err != nil {
		return err
	}
	newHost := hostFromCIDR(cidr)
	env, _ := selftest.LoadRuntimeEnv([]string{RuntimeEnvPath()})
	mgmtHost := hostFromCIDR(env["SWG_MGMT_IP"])
	dataHost := hostFromCIDR(env["SWG_DATA_IP"])
	if plane == "mgmt" && newHost != "" && dataHost != "" && newHost == dataHost {
		return fmt.Errorf("management address must differ from the data address")
	}
	if plane == "data" && newHost != "" && mgmtHost != "" && newHost == mgmtHost {
		return fmt.Errorf("data address must differ from the management address")
	}
	planes, err := LoadAppliedPlaneNetwork()
	if err != nil {
		return fmt.Errorf("change-%s-address: %w", plane, err)
	}
	if planes.Mode != "linked" && planes.Mode != "isolated" {
		return fmt.Errorf("change-%s-address: applied netplan mode %q is not linked or isolated", plane, planes.Mode)
	}
	if planes.Mode == "linked" {
		return nil
	}
	if planes.MgmtNIC == "" || planes.DataNIC == "" || planes.MgmtNIC == planes.DataNIC {
		return fmt.Errorf("change-%s-address: isolated mode requires two distinct NICs from applied netplan", plane)
	}
	planeNIC, otherNIC := planes.MgmtNIC, planes.DataNIC
	if plane == "data" {
		planeNIC, otherNIC = planes.DataNIC, planes.MgmtNIC
	}
	if AddressOnInterface(planeNIC, newHost) {
		return nil
	}
	if AddressOnInterface(otherNIC, newHost) {
		return fmt.Errorf("isolated mode: %s address %s is on %s, not on the %s NIC %s",
			planeLabel(plane), newHost, otherNIC, planeLabel(plane), planeNIC)
	}
	return nil
}

func planeLabel(plane string) string {
	if plane == "data" {
		return "data"
	}
	return "management"
}

func hostFromCIDR(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	host, _, ok := strings.Cut(s, "/")
	if ok {
		return strings.TrimSpace(host)
	}
	return s
}
