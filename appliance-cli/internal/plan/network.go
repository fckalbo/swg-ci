package plan

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	NetplanPath = "/etc/netplan/99-amastan.yaml"
)

// Sysfs root for MAC lookup (tests override).
var netplanSysfsRoot = "/sys/class/net"

// SetNetplanSysfsRootForTest overrides NIC sysfs root (tests only).
func SetNetplanSysfsRootForTest(root string) { netplanSysfsRoot = root }

// ResetNetplanSysfsRootForTest restores the default sysfs root.
func ResetNetplanSysfsRootForTest() { netplanSysfsRoot = "/sys/class/net" }

// NetworkChanged reports whether desired network fields differ from current.
func NetworkChanged(cur Current, d Desired) bool {
	return cur.NetMode != d.NetMode ||
		cur.MgmtNIC != d.MgmtNIC ||
		cur.DataNIC != d.DataNIC ||
		cur.MgmtAddr != d.MgmtAddr ||
		cur.DataAddr != d.DataAddr ||
		cur.Gateway != d.Gateway ||
		cur.MgmtMAC != d.MgmtMAC ||
		cur.DataMAC != d.DataMAC ||
		cur.MgmtVLAN != d.MgmtVLAN ||
		cur.DataVLAN != d.DataVLAN ||
		cur.MgmtMTU != d.MgmtMTU ||
		cur.DataMTU != d.DataMTU ||
		cur.MgmtBondMode != d.MgmtBondMode ||
		cur.DataBondMode != d.DataBondMode ||
		!stringSlicesEqual(cur.MgmtBondMembers, d.MgmtBondMembers) ||
		!stringSlicesEqual(cur.DataBondMembers, d.DataBondMembers)
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func readNICMAC(name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("empty NIC name")
	}
	path := filepath.Join(netplanSysfsRoot, name, "address")
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("cannot read MAC for NIC %s (check %s exists and the VM NIC is present): %w", name, path, err)
	}
	mac := strings.TrimSpace(string(raw))
	if mac == "" || mac == "00:00:00:00:00:00" {
		return "", fmt.Errorf("MAC for NIC %s is missing (check %s; the interface may be down or not yet created)", name, path)
	}
	return mac, nil
}

func resolveRoleMAC(explicit, nic string, lookup bool) (string, error) {
	if mac := strings.TrimSpace(explicit); mac != "" {
		return mac, nil
	}
	if !lookup {
		return "", nil
	}
	return readNICMAC(nic)
}

// PinMACsFromSysfs fills empty role MAC fields from sysfs when the address file
// exists. It does not set LookupMAC (so a missing address stays legacy name-only
// unless the caller demanded LookupMAC). Bond member MACs are resolved at render
// time when LookupMAC is set.
func PinMACsFromSysfs(d *Desired) {
	if d == nil {
		return
	}
	if strings.TrimSpace(d.MgmtMAC) == "" && !bondConfigured(d.MgmtBondMode, d.MgmtBondMembers) {
		if mac, err := readNICMAC(d.MgmtNIC); err == nil {
			d.MgmtMAC = mac
		}
	}
	if strings.TrimSpace(d.DataMAC) == "" && !bondConfigured(d.DataBondMode, d.DataBondMembers) {
		if mac, err := readNICMAC(d.DataNIC); err == nil {
			d.DataMAC = mac
		}
	}
}

func bondConfigured(mode string, members []string) bool {
	return strings.TrimSpace(mode) != "" || len(members) > 0
}

func memberMACs(members []string, lookup bool) ([]string, map[string]string, error) {
	var order []string
	out := map[string]string{}
	for _, m := range members {
		m = strings.TrimSpace(m)
		if m == "" {
			continue
		}
		order = append(order, m)
		if !lookup {
			out[m] = ""
			continue
		}
		mac, err := readNICMAC(m)
		if err != nil {
			return nil, nil, err
		}
		out[m] = mac
	}
	sort.Strings(order)
	return order, out, nil
}

// RenderNetplanYAML builds netplan v2 for the appliance planes.
//
// linked (default): management and data addresses on the management NIC.
// isolated: the data address goes on the data NIC when one is chosen.
// A default route is written only when a gateway was entered: falling back to
// the appliance's own address would install a route via itself.
//
// W3-P: empty MgmtNIC fails closed (no hardcoded ens3).
// W4-HW-a: optional MAC match+set-name, VLAN, bond (active-backup|802.3ad), MTU.
// Desired without MAC/VLAN/bond/MTU stays byte-identical to the pre-W4 renderer.
func RenderNetplanYAML(d Desired) (string, error) {
	nic := strings.TrimSpace(d.MgmtNIC)
	if nic == "" {
		return "", fmt.Errorf("management NIC (MgmtNIC) is required; refusing empty value (fail closed)")
	}
	mgmt := strings.TrimSpace(d.MgmtAddr)
	data := strings.TrimSpace(d.DataAddr)
	dataNIC := strings.TrimSpace(d.DataNIC)
	splitData := strings.TrimSpace(d.NetMode) == "isolated" && dataNIC != "" && dataNIC != nic && data != "" && data != mgmt

	mgmtBond := bondConfigured(d.MgmtBondMode, d.MgmtBondMembers)
	dataBond := splitData && bondConfigured(d.DataBondMode, d.DataBondMembers)

	mgmtMAC, err := resolveRoleMAC(d.MgmtMAC, nic, d.LookupMAC && !mgmtBond)
	if err != nil {
		return "", fmt.Errorf("management role: %w", err)
	}
	dataMAC := ""
	if splitData && !dataBond {
		dataMAC, err = resolveRoleMAC(d.DataMAC, dataNIC, d.LookupMAC)
		if err != nil {
			return "", fmt.Errorf("data role: %w", err)
		}
	}

	useExt := mgmtMAC != "" || dataMAC != "" ||
		d.MgmtVLAN > 0 || (splitData && d.DataVLAN > 0) ||
		d.MgmtMTU > 0 || d.DataMTU > 0 ||
		mgmtBond || dataBond

	if !useExt {
		return renderNetplanLegacy(d, nic, mgmt, data, dataNIC, splitData)
	}
	return renderNetplanExtended(d, nic, mgmt, data, dataNIC, splitData, mgmtMAC, dataMAC, mgmtBond, dataBond)
}

func renderNetplanLegacy(d Desired, nic, mgmt, data, dataNIC string, splitData bool) (string, error) {
	var b strings.Builder
	b.WriteString("network:\n  version: 2\n  ethernets:\n")
	b.WriteString(fmt.Sprintf("    %s:\n", nic))
	b.WriteString("      dhcp4: false\n")
	if mgmt != "" {
		b.WriteString("      addresses:\n")
		b.WriteString(fmt.Sprintf("        - %s\n", mgmt))
		if data != "" && data != mgmt && !splitData {
			b.WriteString(fmt.Sprintf("        - %s\n", data))
		}
	}
	writeRoutesDNS(&b, d)
	if splitData {
		b.WriteString(fmt.Sprintf("    %s:\n", dataNIC))
		b.WriteString("      dhcp4: false\n")
		b.WriteString("      addresses:\n")
		b.WriteString(fmt.Sprintf("        - %s\n", data))
	}
	return b.String(), nil
}

func writeRoutesDNS(b *strings.Builder, d Desired) {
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
}

func writeEthernet(b *strings.Builder, name, mac string, addrs []string, mtu int, withRoutes bool, d Desired) {
	b.WriteString(fmt.Sprintf("    %s:\n", name))
	if mac != "" {
		b.WriteString("      match:\n")
		b.WriteString(fmt.Sprintf("        macaddress: %q\n", mac))
		b.WriteString(fmt.Sprintf("      set-name: %s\n", name))
	}
	b.WriteString("      dhcp4: false\n")
	if len(addrs) > 0 {
		b.WriteString("      addresses:\n")
		for _, a := range addrs {
			b.WriteString(fmt.Sprintf("        - %s\n", a))
		}
	}
	if mtu > 0 && len(addrs) > 0 {
		b.WriteString(fmt.Sprintf("      mtu: %d\n", mtu))
	}
	if withRoutes {
		writeRoutesDNS(b, d)
	}
}

func writeBondBlock(b *strings.Builder, name, mode string, members []string, addrs []string, mtu int, withRoutes bool, d Desired) {
	b.WriteString(fmt.Sprintf("    %s:\n", name))
	b.WriteString("      interfaces:\n")
	cleaned := make([]string, 0, len(members))
	for _, m := range members {
		m = strings.TrimSpace(m)
		if m != "" {
			cleaned = append(cleaned, m)
		}
	}
	sort.Strings(cleaned)
	for _, m := range cleaned {
		b.WriteString(fmt.Sprintf("        - %s\n", m))
	}
	b.WriteString("      parameters:\n")
	b.WriteString(fmt.Sprintf("        mode: %s\n", strings.TrimSpace(mode)))
	b.WriteString("      dhcp4: false\n")
	if len(addrs) > 0 {
		b.WriteString("      addresses:\n")
		for _, a := range addrs {
			b.WriteString(fmt.Sprintf("        - %s\n", a))
		}
		if mtu > 0 {
			b.WriteString(fmt.Sprintf("      mtu: %d\n", mtu))
		}
		if withRoutes {
			writeRoutesDNS(b, d)
		}
	}
}

func renderNetplanExtended(d Desired, nic, mgmt, data, dataNIC string, splitData bool, mgmtMAC, dataMAC string, mgmtBond, dataBond bool) (string, error) {
	mgmtOnVLAN := d.MgmtVLAN > 0
	dataOnVLAN := splitData && d.DataVLAN > 0

	mgmtOrder, mgmtMemberMACs, err := memberMACs(d.MgmtBondMembers, d.LookupMAC && mgmtBond)
	if err != nil {
		return "", fmt.Errorf("management bond member: %w", err)
	}
	dataOrder, dataMemberMACs, err := memberMACs(d.DataBondMembers, d.LookupMAC && dataBond)
	if err != nil {
		return "", fmt.Errorf("data bond member: %w", err)
	}

	var b strings.Builder
	b.WriteString("network:\n  version: 2\n  ethernets:\n")

	written := map[string]bool{}
	writeMember := func(name, mac string) {
		if written[name] {
			return
		}
		written[name] = true
		writeEthernet(&b, name, mac, nil, 0, false, d)
	}

	if mgmtBond {
		for _, name := range mgmtOrder {
			writeMember(name, mgmtMemberMACs[name])
		}
	}
	if dataBond {
		for _, name := range dataOrder {
			writeMember(name, dataMemberMACs[name])
		}
	}
	if mgmtOnVLAN && !mgmtBond {
		writeMember(nic, mgmtMAC)
	}
	if dataOnVLAN && !dataBond {
		writeMember(dataNIC, dataMAC)
	}

	if !mgmtBond && !mgmtOnVLAN {
		var addrs []string
		if mgmt != "" {
			addrs = append(addrs, mgmt)
			if data != "" && data != mgmt && !splitData {
				addrs = append(addrs, data)
			}
		}
		written[nic] = true
		writeEthernet(&b, nic, mgmtMAC, addrs, d.MgmtMTU, true, d)
	}
	if splitData && !dataBond && !dataOnVLAN {
		written[dataNIC] = true
		writeEthernet(&b, dataNIC, dataMAC, []string{data}, d.DataMTU, false, d)
	}

	if mgmtBond || dataBond {
		b.WriteString("  bonds:\n")
		if mgmtBond {
			var addrs []string
			if !mgmtOnVLAN {
				if mgmt != "" {
					addrs = append(addrs, mgmt)
					if data != "" && data != mgmt && !splitData {
						addrs = append(addrs, data)
					}
				}
			}
			writeBondBlock(&b, nic, d.MgmtBondMode, d.MgmtBondMembers, addrs, d.MgmtMTU, !mgmtOnVLAN, d)
		}
		if dataBond {
			var addrs []string
			if !dataOnVLAN && data != "" {
				addrs = append(addrs, data)
			}
			writeBondBlock(&b, dataNIC, d.DataBondMode, d.DataBondMembers, addrs, d.DataMTU, false, d)
		}
	}

	if mgmtOnVLAN || dataOnVLAN {
		b.WriteString("  vlans:\n")
		if mgmtOnVLAN {
			vname := fmt.Sprintf("%s.%d", nic, d.MgmtVLAN)
			b.WriteString(fmt.Sprintf("    %s:\n", vname))
			b.WriteString(fmt.Sprintf("      id: %d\n", d.MgmtVLAN))
			b.WriteString(fmt.Sprintf("      link: %s\n", nic))
			var addrs []string
			if mgmt != "" {
				addrs = append(addrs, mgmt)
				if data != "" && data != mgmt && !splitData {
					addrs = append(addrs, data)
				}
			}
			if len(addrs) > 0 {
				b.WriteString("      addresses:\n")
				for _, a := range addrs {
					b.WriteString(fmt.Sprintf("        - %s\n", a))
				}
			}
			if d.MgmtMTU > 0 {
				b.WriteString(fmt.Sprintf("      mtu: %d\n", d.MgmtMTU))
			}
			writeRoutesDNS(&b, d)
		}
		if dataOnVLAN {
			vname := fmt.Sprintf("%s.%d", dataNIC, d.DataVLAN)
			b.WriteString(fmt.Sprintf("    %s:\n", vname))
			b.WriteString(fmt.Sprintf("      id: %d\n", d.DataVLAN))
			b.WriteString(fmt.Sprintf("      link: %s\n", dataNIC))
			if data != "" {
				b.WriteString("      addresses:\n")
				b.WriteString(fmt.Sprintf("        - %s\n", data))
			}
			if d.DataMTU > 0 {
				b.WriteString(fmt.Sprintf("      mtu: %d\n", d.DataMTU))
			}
		}
	}

	return b.String(), nil
}
