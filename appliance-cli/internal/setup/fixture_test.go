package setup

import "github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"

// GoldenHardware is the fixed profile used in golden screen tests (matches doc mock-ups).
func GoldenHardware() Hardware {
	return Hardware{
		CPUCores:  12,
		RAMGiB:    47,
		HasGPU:    false,
		DiskGiB:   392,
		DiskKnown: true,
		NICCount:  2,
		NICs:      []string{"ens3", "ens4"},
	}
}

// GoldenDraft returns a valid in-memory draft used by golden screens (no live IPs).
func GoldenDraft(hw Hardware) Draft {
	return Draft{
		Hardware:   hw,
		Lang:       ui.LangEN,
		Pack:       PackCommunityStandard,
		Layout:     LayoutStandard,
		EULAAccept: true,
		EULAAtEnd:  true,
		Network: NetworkDraft{
			Mode:        "linked",
			MgmtNIC:     "ens3",
			DataNIC:     "ens3",
			MgmtAddr:    "192.0.2.10/24",
			DataAddr:    "192.0.2.11/24",
			Gateway:     "192.0.2.1",
			DNS:         []string{"192.0.2.53"},
			InternetVia: "direct",
		},
		Identity: IdentityDraft{
			Hostname:  "swg01",
			AdminFQDN: "swg.example.test",
			Timezone:  "Africa/Algiers",
			NTP:       []string{"192.0.2.53"},
		},
		Accounts: AccountsDraft{
			AdminUser:       "it.security",
			AlertEmail:      "soc@example.test",
			ConsoleUser:     DefaultConsoleUser,
			AdminPassword:   "CorrectHorse1",
			ConsolePassword: "BatteryStaple2",
		},
		Certs: CertsDraft{Inspection: "generate", AdminUI: "ca-issued"},
		Storage: StorageDraft{
			DataDisk:      "/dev/sdb",
			DiskEncAck:    false,
			RetentionDays: 90,
			BackupType:    "local",
			BackupPath:    "/var/lib/amastan/backup",
			Schedule:      "0 2 * * *",
			Keep:          14,
		},
		Directory: DirectoryDraft{Skipped: true},
		Alerts:    AlertsDraft{Skipped: true},
		Traffic: TrafficDraft{
			Agent:         true,
			ExplicitProxy: true,
			Inspection:    true,
			NeverInspect:  []string{"banking", "health", "government"},
			FailMode:      "closed",
			StartPolicy:   "recommended",
			SSHMgmtOnly:   true,
			RemoteSupport: false,
			Updates:       "offline",
		},
		Probe: ProbeResult{PingOK: true, DNSOK: true, UpdateOK: true, UpdatesOffline: true, Ran: true, Detail: "fixture"},
	}
}

// FakeProbe returns configured results without touching the network (tests only).
type FakeProbe struct {
	PingOK   bool
	DNSOK    bool
	UpdateOK bool
	Detail   string
}

func (f FakeProbe) Check(Draft) ProbeResult {
	return ProbeResult{
		PingOK:   f.PingOK,
		DNSOK:    f.DNSOK,
		UpdateOK: f.UpdateOK,
		Detail:   f.Detail,
	}
}
