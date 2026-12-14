package priv

import (
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
)

// Ubuntu 24.04 absolute paths for helpers invoked by amastan-priv (no PATH lookup).
const (
	BinHostnamectl = "/usr/bin/hostnamectl"
	BinTimedatectl = "/usr/bin/timedatectl"
	BinSystemctl   = "/usr/bin/systemctl"
	BinChronyc     = "/usr/bin/chronyc"
	BinJournalctl  = "/usr/bin/journalctl"
	BinUseradd     = "/usr/sbin/useradd"
	BinID          = "/usr/bin/id"
	BinNetplan     = "/usr/sbin/netplan"
	BinIP          = "/usr/sbin/ip"
)

// ResolveNetplanBin returns the netplan binary (test override only with disposable marker).
func ResolveNetplanBin() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_NETPLAN_BIN"); ok && p != "" {
		return p
	}
	return BinNetplan
}

// ResolveIPBin returns the ip binary (test override only with disposable marker).
func ResolveIPBin() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_IP_BIN"); ok && p != "" {
		return p
	}
	return BinIP
}

// ChronySourcesPath holds the NTP servers chosen in Setup (chrony sourcedir).
const ChronySourcesPath = "/etc/chrony/sources.d/amastan.sources"
