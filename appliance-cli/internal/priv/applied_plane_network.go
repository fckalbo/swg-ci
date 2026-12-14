package priv

import (
	"fmt"
	"os"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/selftest"
	"gopkg.in/yaml.v3"
)

// AppliedNetplanPath is the durable netplan Setup (and post-Setup address
// changes) write. Preferred over NetplanDesiredPath(), which lives under /run
// and may be gone after reboot.
const AppliedNetplanPath = "/etc/netplan/99-amastan.yaml"

// AppliedPlaneNetwork is the management/data plane layout Setup actually
// applied: mode, NICs, addresses, gateway and DNS as recorded in netplan.
type AppliedPlaneNetwork struct {
	Mode     string // linked | isolated — from netplan structure, never NIC names
	MgmtNIC  string
	DataNIC  string
	MgmtAddr string
	DataAddr string
	Gateway  string
	DNS      []string
	Source   string // path the body was read from
}

type netplanDoc struct {
	Network struct {
		Ethernets map[string]netplanEth `yaml:"ethernets"`
	} `yaml:"network"`
}

type netplanEth struct {
	Addresses   []string       `yaml:"addresses"`
	Routes      []netplanRoute `yaml:"routes"`
	Nameservers struct {
		Addresses []string `yaml:"addresses"`
	} `yaml:"nameservers"`
}

type netplanRoute struct {
	To  string `yaml:"to"`
	Via string `yaml:"via"`
}

// LoadAppliedPlaneNetwork reads NICs, addresses and mode from the netplan
// Setup applied. Source order: applied AppliedNetplanPath under LiveRoot, then
// NetplanDesiredPath() staging. Mode is linked when one ethernet holds the
// plane addresses, isolated when two ethernets do — never inferred from NIC
// name strings. Fails closed when the file, NICs or mode cannot be determined.
func LoadAppliedPlaneNetwork() (AppliedPlaneNetwork, error) {
	var lastErr error
	for _, path := range []string{PathInRoot(AppliedNetplanPath), NetplanDesiredPath()} {
		body, err := os.ReadFile(path)
		if err != nil {
			lastErr = err
			continue
		}
		planes, err := parseAppliedPlaneNetwork(body, path)
		if err != nil {
			return AppliedPlaneNetwork{}, err
		}
		return planes, nil
	}
	if lastErr != nil {
		return AppliedPlaneNetwork{}, fmt.Errorf("cannot read applied netplan (%s) or desired staging: %w", AppliedNetplanPath, lastErr)
	}
	return AppliedPlaneNetwork{}, fmt.Errorf("cannot read applied netplan (%s) or desired staging", AppliedNetplanPath)
}

func parseAppliedPlaneNetwork(body []byte, source string) (AppliedPlaneNetwork, error) {
	var doc netplanDoc
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return AppliedPlaneNetwork{}, fmt.Errorf("parse applied netplan %s: %w", source, err)
	}
	type iface struct {
		name  string
		eth   netplanEth
		addrs []string
	}
	var ifaces []iface
	for name, eth := range doc.Network.Ethernets {
		name = strings.TrimSpace(name)
		if name == "" {
			continue
		}
		var addrs []string
		for _, a := range eth.Addresses {
			a = strings.TrimSpace(a)
			if a != "" {
				addrs = append(addrs, a)
			}
		}
		if len(addrs) == 0 {
			continue
		}
		ifaces = append(ifaces, iface{name: name, eth: eth, addrs: addrs})
	}
	if len(ifaces) == 0 {
		return AppliedPlaneNetwork{}, fmt.Errorf("applied netplan %s: no ethernet with addresses (cannot determine NICs/mode)", source)
	}

	env, _ := selftest.LoadRuntimeEnv([]string{RuntimeEnvPath()})
	mgmtHost := hostFromCIDR(env["SWG_MGMT_IP"])
	dataHost := hostFromCIDR(env["SWG_DATA_IP"])
	if mgmtHost == "" || dataHost == "" {
		return AppliedPlaneNetwork{}, fmt.Errorf("applied netplan %s: runtime.env must hold SWG_MGMT_IP and SWG_DATA_IP to map planes", source)
	}

	out := AppliedPlaneNetwork{Source: source}
	switch len(ifaces) {
	case 1:
		// One ethernet with addresses = linked (Setup wrote both planes there).
		out.Mode = "linked"
		out.MgmtNIC = ifaces[0].name
		out.DataNIC = ifaces[0].name
		out.MgmtAddr, out.DataAddr = pickPlaneAddrs(ifaces[0].addrs, mgmtHost, dataHost)
		if out.MgmtAddr == "" || out.DataAddr == "" {
			return AppliedPlaneNetwork{}, fmt.Errorf("applied netplan %s: linked NIC %s missing management/data address for %s / %s",
				source, ifaces[0].name, mgmtHost, dataHost)
		}
		out.Gateway, out.DNS = gatewayAndDNS(ifaces[0].eth)
	case 2:
		// Two ethernets with addresses = isolated. Assign by address match, not NIC names.
		out.Mode = "isolated"
		for _, iface := range ifaces {
			hasMgmt := addrHostIn(iface.addrs, mgmtHost)
			hasData := addrHostIn(iface.addrs, dataHost)
			if hasMgmt && hasData {
				return AppliedPlaneNetwork{}, fmt.Errorf("applied netplan %s: both plane addresses on %s but two ethernets present", source, iface.name)
			}
			if hasMgmt {
				out.MgmtNIC = iface.name
				out.MgmtAddr = firstAddrForHost(iface.addrs, mgmtHost)
				if out.Gateway == "" {
					out.Gateway, out.DNS = gatewayAndDNS(iface.eth)
				}
			}
			if hasData {
				out.DataNIC = iface.name
				out.DataAddr = firstAddrForHost(iface.addrs, dataHost)
				if out.Gateway == "" {
					out.Gateway, out.DNS = gatewayAndDNS(iface.eth)
				}
			}
		}
		if out.MgmtNIC == "" || out.DataNIC == "" || out.MgmtAddr == "" || out.DataAddr == "" {
			return AppliedPlaneNetwork{}, fmt.Errorf("applied netplan %s: isolated mode but cannot map NICs to SWG_MGMT_IP=%s / SWG_DATA_IP=%s",
				source, mgmtHost, dataHost)
		}
		if out.MgmtNIC == out.DataNIC {
			return AppliedPlaneNetwork{}, fmt.Errorf("applied netplan %s: isolated layout mapped both planes to %s", source, out.MgmtNIC)
		}
	default:
		return AppliedPlaneNetwork{}, fmt.Errorf("applied netplan %s: %d ethernets with addresses (want 1=linked or 2=isolated)", source, len(ifaces))
	}
	return out, nil
}

func pickPlaneAddrs(addrs []string, mgmtHost, dataHost string) (mgmtAddr, dataAddr string) {
	return firstAddrForHost(addrs, mgmtHost), firstAddrForHost(addrs, dataHost)
}

func firstAddrForHost(addrs []string, host string) string {
	for _, a := range addrs {
		if hostFromCIDR(a) == host {
			return a
		}
	}
	return ""
}

func addrHostIn(addrs []string, host string) bool {
	return firstAddrForHost(addrs, host) != ""
}

func gatewayAndDNS(eth netplanEth) (string, []string) {
	gw := ""
	for _, r := range eth.Routes {
		if strings.TrimSpace(r.To) == "default" && strings.TrimSpace(r.Via) != "" {
			gw = strings.TrimSpace(r.Via)
			break
		}
	}
	var dns []string
	for _, d := range eth.Nameservers.Addresses {
		d = strings.TrimSpace(d)
		if d != "" {
			dns = append(dns, d)
		}
	}
	return gw, dns
}
