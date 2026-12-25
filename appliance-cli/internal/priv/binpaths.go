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
	// W9 item 7 round 3 (Q-HARDEN): the update checks a new sshd drop-in with sshd -t on a
	// throwaway host key before it installs it.
	BinSSHD      = "/usr/sbin/sshd"
	BinSSHKeygen = "/usr/bin/ssh-keygen"
)

// ResolveSSHDBin returns the sshd binary (test override only with disposable marker).
func ResolveSSHDBin() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_SSHD_BIN"); ok && p != "" {
		return p
	}
	return BinSSHD
}

// ResolveSSHKeygenBin returns the ssh-keygen binary (test override only with disposable marker).
func ResolveSSHKeygenBin() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_SSH_KEYGEN_BIN"); ok && p != "" {
		return p
	}
	return BinSSHKeygen
}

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
