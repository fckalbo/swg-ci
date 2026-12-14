package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/plan"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/priv"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
)

// validatePlaneAddressCIDR exposes Setup's rule for unit tests (F-110).
func validatePlaneAddressCIDR(cidr string) error {
	return priv.ValidatePlaneAddressCIDR(cidr)
}

func hostFromCIDR(cidr string) string {
	host, _, _ := strings.Cut(strings.TrimSpace(cidr), "/")
	return host
}

// liveChangePlaneAddress changes the management or data address after Setup (F-110).
// Validation matches Setup; the trial is netplan try (same as Setup's network step).
// NICs and mode are read from the applied netplan Setup wrote (priv.AppliedNetplanPath,
// falling back to priv.NetplanDesiredPath()); never hardcoded, never inferred from NIC names.
func liveChangePlaneAddress(plane, cidr string) error {
	if err := priv.ValidatePlaneAddressCIDR(cidr); err != nil {
		return err
	}
	if !priv.SetupDonePresent() {
		return fmt.Errorf("change-%s-address: finish Setup first", plane)
	}
	if err := priv.RefusePlaneAddressChange(plane, cidr); err != nil {
		return err
	}
	planes, err := priv.LoadAppliedPlaneNetwork()
	if err != nil {
		return fmt.Errorf("change-%s-address: %w", plane, err)
	}
	if planes.Mode != "linked" && planes.Mode != "isolated" {
		return fmt.Errorf("change-%s-address: cannot determine network mode from applied netplan", plane)
	}
	if strings.TrimSpace(planes.MgmtNIC) == "" || strings.TrimSpace(planes.DataNIC) == "" {
		return fmt.Errorf("change-%s-address: cannot determine NICs from applied netplan", plane)
	}
	if planes.Mode == "isolated" && planes.MgmtNIC == planes.DataNIC {
		return fmt.Errorf("change-%s-address: isolated mode requires two distinct NICs", plane)
	}

	host := hostFromCIDR(cidr)
	env, _ := selftest.LoadRuntimeEnv([]string{priv.RuntimeEnvPath()})
	mgmtCIDR := withPrefix(env["SWG_MGMT_IP"], cidr, plane == "mgmt")
	dataCIDR := withPrefix(env["SWG_DATA_IP"], cidr, plane == "data")
	if plane == "mgmt" {
		mgmtCIDR = cidr
	} else {
		dataCIDR = cidr
	}
	if mgmtCIDR == "" || dataCIDR == "" {
		return fmt.Errorf("change-%s-address: runtime.env must already hold SWG_MGMT_IP and SWG_DATA_IP", plane)
	}
	if sameHostIP(mgmtCIDR, dataCIDR) {
		return fmt.Errorf("management and data addresses must differ")
	}

	gateway := strings.TrimSpace(planes.Gateway)
	if gateway == "" {
		gateway = strings.TrimSpace(env["SWG_GATEWAY"])
	}
	dns := planes.DNS
	if len(dns) == 0 {
		dns = splitCSV(env["SWG_DNS"])
	}

	desired := plan.Desired{
		NetMode:  planes.Mode,
		MgmtNIC:  planes.MgmtNIC,
		DataNIC:  planes.DataNIC,
		MgmtAddr: ensureCIDR(mgmtCIDR),
		DataAddr: ensureCIDR(dataCIDR),
		Gateway:  gateway,
		DNS:      dns,
	}
	if err := plan.WriteNetworkStaging(desired); err != nil {
		return fmt.Errorf("stage netplan: %w", err)
	}
	if err := liveNetplanWrite(plan.NetplanPath); err != nil {
		return err
	}
	if err := liveNetplanApply(plan.NetplanPath); err != nil {
		return err
	}
	key := "SWG_DATA_IP"
	if plane == "mgmt" {
		key = "SWG_MGMT_IP"
	}
	if err := liveRuntimeSet(key + "=" + host); err != nil {
		return err
	}
	// Same order as Setup FullApply: runtime-set, then host-firewall-apply so both
	// planes (especially a new data address) are opened before the operator continues.
	if err := liveHostFirewallApply(); err != nil {
		return fmt.Errorf("address changed but host-firewall-apply failed: %w", err)
	}
	// Data publishes bind at stack start; a data address change needs a restart.
	if plane == "data" {
		fmt.Fprintln(os.Stdout, "data address updated; restarting the stack so published ports follow it")
		if err := liveStackRestart(); err != nil {
			return fmt.Errorf("address changed but stack-restart failed: %w", err)
		}
	}
	return nil
}

func withPrefix(ip, newCIDR string, useNew bool) string {
	if useNew {
		return newCIDR
	}
	ip = strings.TrimSpace(ip)
	if ip == "" {
		return ""
	}
	if strings.Contains(ip, "/") {
		return ip
	}
	if _, pref, ok := strings.Cut(newCIDR, "/"); ok && pref != "" {
		return ip + "/" + pref
	}
	return ip + "/24"
}

func ensureCIDR(s string) string {
	s = strings.TrimSpace(s)
	if s == "" || strings.Contains(s, "/") {
		return s
	}
	return s + "/24"
}

func sameHostIP(a, b string) bool {
	return hostFromCIDR(a) != "" && hostFromCIDR(a) == hostFromCIDR(b)
}

func splitCSV(s string) []string {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p != "" {
			out = append(out, p)
		}
	}
	return out
}
