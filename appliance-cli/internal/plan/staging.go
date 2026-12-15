package plan

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
)

// WriteNetworkStaging prepares files consumed by amastan-priv netplan/probe verbs.
func WriteNetworkStaging(d Desired) error {
	if strings.TrimSpace(d.MgmtNIC) == "" {
		return fmt.Errorf("management NIC (MgmtNIC) is required; refusing empty value (fail closed)")
	}
	dir := priv.ApplyStateDir()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	// W4-HW-a production path: always resolve MACs from sysfs (or explicit Desired
	// MAC). Missing MAC fails closed with a plain message — never silently fall
	// back to name-only. Legacy Desired rendered without LookupMAC (old stored
	// plans / unit tests of the renderer) stays byte-identical.
	d.LookupMAC = true
	body, err := RenderNetplanYAML(d)
	if err != nil {
		return err
	}
	if err := os.WriteFile(priv.NetplanDesiredPath(), []byte(body), 0o600); err != nil {
		return err
	}
	mgmt := gatewayHost(d.MgmtAddr)
	if mgmt == "" {
		mgmt = strings.TrimSpace(d.MgmtAddr)
		if i := strings.IndexByte(mgmt, '/'); i >= 0 {
			mgmt = mgmt[:i]
		}
	}
	if mgmt != "" {
		if err := os.WriteFile(priv.ProbeMgmtPath(), []byte(mgmt+"\n"), 0o600); err != nil {
			return err
		}
	}
	gw := strings.TrimSpace(d.Gateway)
	if gw == "" {
		gw = gatewayHost(d.MgmtAddr)
	}
	if gw != "" {
		if err := os.WriteFile(priv.ProbeGatewayPath(), []byte(gw+"\n"), 0o600); err != nil {
			return err
		}
	}
	if nic := strings.TrimSpace(d.MgmtNIC); nic != "" {
		if err := os.WriteFile(priv.ProbeNICPath(), []byte(nic+"\n"), 0o600); err != nil {
			return err
		}
	}
	if len(d.DNS) > 0 {
		dns := strings.TrimSpace(d.DNS[0])
		if dns != "" {
			if err := os.WriteFile(priv.ProbeDNSPath(), []byte(dns+"\n"), 0o600); err != nil {
				return err
			}
		}
	}
	_ = filepath.Clean(dir)
	return nil
}
