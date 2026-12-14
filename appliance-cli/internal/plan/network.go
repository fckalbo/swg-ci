package plan

import (
	"fmt"
	"strings"
)

const (
	NetplanPath = "/etc/netplan/99-amastan.yaml"
)

// NetworkChanged reports whether desired network fields differ from current.
func NetworkChanged(cur Current, d Desired) bool {
	return cur.NetMode != d.NetMode ||
		cur.MgmtNIC != d.MgmtNIC ||
		cur.DataNIC != d.DataNIC ||
		cur.MgmtAddr != d.MgmtAddr ||
		cur.DataAddr != d.DataAddr ||
		cur.Gateway != d.Gateway
}

// RenderNetplanYAML builds netplan v2 for the appliance planes.
//
// linked (default): management and data addresses on the management NIC.
// isolated: the data address goes on the data NIC when one is chosen.
// A default route is written only when a gateway was entered: falling back to
// the appliance's own address would install a route via itself.
//
// W3-P: empty MgmtNIC fails closed (no hardcoded ens3).
func RenderNetplanYAML(d Desired) (string, error) {
	nic := strings.TrimSpace(d.MgmtNIC)
	if nic == "" {
		return "", fmt.Errorf("management NIC (MgmtNIC) is required; refusing empty value (fail closed)")
	}
	mgmt := strings.TrimSpace(d.MgmtAddr)
	data := strings.TrimSpace(d.DataAddr)
	dataNIC := strings.TrimSpace(d.DataNIC)
	splitData := strings.TrimSpace(d.NetMode) == "isolated" && dataNIC != "" && dataNIC != nic && data != "" && data != mgmt

	var b strings.Builder
	b.WriteString("network:\n  version: 2\n  ethernets:\n")
	b.WriteString(fmt.Sprintf("    %s:\n", nic))
	// The installer leaves a DHCP config for this NIC; static planes replace it.
	b.WriteString("      dhcp4: false\n")
	if mgmt != "" {
		b.WriteString("      addresses:\n")
		b.WriteString(fmt.Sprintf("        - %s\n", mgmt))
		if data != "" && data != mgmt && !splitData {
			b.WriteString(fmt.Sprintf("        - %s\n", data))
		}
	}
	if gw := strings.TrimSpace(d.Gateway); gw != "" {
		b.WriteString("      routes:\n")
		b.WriteString(fmt.Sprintf("        - to: default\n          via: %s\n", gw))
	}
	var dns []string
	for _, s := range d.DNS {
		if s = strings.TrimSpace(s); s != "" {
			dns = append(dns, s)
		}
	}
	if len(dns) > 0 {
		b.WriteString("      nameservers:\n        addresses:\n")
		for _, s := range dns {
			b.WriteString(fmt.Sprintf("          - %s\n", s))
		}
	}
	if splitData {
		b.WriteString(fmt.Sprintf("    %s:\n", dataNIC))
		b.WriteString("      dhcp4: false\n")
		b.WriteString("      addresses:\n")
		b.WriteString(fmt.Sprintf("        - %s\n", data))
	}
	return b.String(), nil
}
