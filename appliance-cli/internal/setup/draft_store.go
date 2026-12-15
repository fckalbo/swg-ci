package setup

import (
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/diskencrypt"
	"github.com/Kabdi-Kalboddine/swg-project/appliance-cli/internal/ui"
)

// DefaultDraftPath keeps Setup's answers across a reboot (root-only, 0600).
// It never holds passwords, the licence key, the recovery code or any secret:
// those are asked again.
const DefaultDraftPath = "/var/lib/amastan/setup-draft.json"

// draftPath is where answers are kept; "" (not kept) unless Setup runs as root,
// as it does on tty1, so a developer or test run never writes /var/lib/amastan.
func draftPath() string {
	if p, ok := diskencrypt.ResolveTestEnv("AMASTAN_SETUP_DRAFT"); ok && p != "" {
		return p
	}
	if os.Geteuid() != 0 {
		return ""
	}
	return DefaultDraftPath
}

// savedDraft is the on-disk form. Field by field on purpose: a new Draft field
// is not persisted until someone decides it is not a secret.
type savedDraft struct {
	Version    int    `json:"version"`
	Step       int    `json:"step"`
	Lang       string `json:"lang"`
	Pack       string `json:"pack"`
	Layout     string `json:"layout"`
	EULASha256 string `json:"eula_sha256"`
	EULAAccept bool   `json:"eula_accept"`

	Network struct {
		Mode        string   `json:"mode"`
		MgmtNIC     string   `json:"mgmt_nic"`
		DataNIC     string   `json:"data_nic"`
		MgmtAddr    string   `json:"mgmt_addr"`
		DataAddr    string   `json:"data_addr"`
		Gateway     string   `json:"gateway"`
		DNS         []string `json:"dns"`
		VLAN        string   `json:"vlan"`
		InternetVia string   `json:"internet_via"`
		ProxyURL    string   `json:"proxy_url"`
		ProxyUser   string   `json:"proxy_user"`
	} `json:"network"`
	Identity IdentityDraft `json:"identity"`
	Accounts struct {
		AdminUser   string `json:"admin_user"`
		AlertEmail  string `json:"alert_email"`
		ConsoleUser string `json:"console_user"`
		SSHKeyOnly  bool   `json:"ssh_key_only"`
		SSHPubKey   string `json:"ssh_pub_key"`
	} `json:"accounts"`
	Certs   CertsDraft `json:"certs"`
	Storage struct {
		DataDisk            string `json:"data_disk"`
		RetentionDays       int    `json:"retention_days"`
		RetentionCapPercent int    `json:"retention_disk_percent,omitempty"`
		BackupType          string `json:"backup_type"`
		BackupPath          string `json:"backup_path"`
		Schedule            string `json:"schedule"`
		Keep                int    `json:"keep"`
	} `json:"storage"`
	Directory struct {
		Skipped    bool   `json:"skipped"`
		URL        string `json:"url"`
		BaseDN     string `json:"base_dn"`
		BindUser   string `json:"bind_user"`
		AdminGroup string `json:"admin_group"`
	} `json:"directory"`
	Alerts  AlertsDraft  `json:"alerts"`
	Traffic TrafficDraft `json:"traffic"`
}

const savedDraftVersion = 1

// stripURLSecret drops a password embedded in a URL (user:pass@host).
func stripURLSecret(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User == nil {
		if strings.Contains(raw, "@") {
			return "" // unparseable but may carry credentials: do not keep it
		}
		return raw
	}
	if _, has := u.User.Password(); has {
		u.User = url.User(u.User.Username())
	}
	return u.String()
}

func toSaved(d Draft, step int) savedDraft {
	var s savedDraft
	s.Version = savedDraftVersion
	s.Step = step
	s.Lang = string(d.Lang)
	s.Pack = string(d.Pack)
	s.Layout = string(d.Layout)
	s.EULASha256 = d.EULASha256
	s.EULAAccept = d.EULAAccept
	n := d.Network
	s.Network.Mode, s.Network.MgmtNIC, s.Network.DataNIC = n.Mode, n.MgmtNIC, n.DataNIC
	s.Network.MgmtAddr, s.Network.DataAddr, s.Network.Gateway = n.MgmtAddr, n.DataAddr, n.Gateway
	s.Network.DNS, s.Network.VLAN, s.Network.InternetVia = n.DNS, n.VLAN, n.InternetVia
	s.Network.ProxyURL, s.Network.ProxyUser = stripURLSecret(n.ProxyURL), n.ProxyUser
	s.Identity = d.Identity
	a := d.Accounts
	s.Accounts.AdminUser, s.Accounts.AlertEmail, s.Accounts.ConsoleUser = a.AdminUser, a.AlertEmail, a.ConsoleUser
	s.Accounts.SSHKeyOnly, s.Accounts.SSHPubKey = a.SSHKeyOnly, a.SSHPubKey
	s.Certs = d.Certs
	st := d.Storage
	s.Storage.DataDisk, s.Storage.RetentionDays, s.Storage.BackupType = st.DataDisk, st.RetentionDays, st.BackupType
	s.Storage.RetentionCapPercent = st.RetentionCapPercent
	s.Storage.BackupPath, s.Storage.Schedule, s.Storage.Keep = st.BackupPath, st.Schedule, st.Keep
	dir := d.Directory
	s.Directory.Skipped, s.Directory.URL, s.Directory.BaseDN = dir.Skipped, stripURLSecret(dir.URL), dir.BaseDN
	s.Directory.BindUser, s.Directory.AdminGroup = dir.BindUser, dir.AdminGroup
	s.Alerts = d.Alerts
	s.Traffic = d.Traffic
	return s
}

// SaveDraft writes the non-secret answers and the current step (0600, atomic).
func SaveDraft(path string, d Draft, step int) error {
	body, err := json.MarshalIndent(toSaved(d, step), "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// LoadDraft reads a saved draft; ok is false when there is none or it is unreadable.
func LoadDraft(path string) (savedDraft, bool) {
	body, err := os.ReadFile(path)
	if err != nil {
		return savedDraft{}, false
	}
	var s savedDraft
	if err := json.Unmarshal(body, &s); err != nil || s.Version != savedDraftVersion {
		return savedDraft{}, false
	}
	return s, true
}

// RemoveDraft deletes the saved answers (after a successful apply).
func RemoveDraft(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func hasNIC(hw Hardware, name string) bool {
	for _, n := range hw.NICs {
		if n == name {
			return true
		}
	}
	return false
}

// restoreDraft overlays saved answers on a fresh draft. Hardware stays the one
// detected now; a saved card name that no longer exists keeps the fresh choice.
// It returns the step to resume at: never past Accounts (passwords are asked
// again) and never past Licence for a paid pack (the key is not kept).
func restoreDraft(fresh Draft, s savedDraft) (Draft, int) {
	d := fresh
	if s.Lang != "" {
		d.Lang = ui.ParseLang(s.Lang)
	}
	if _, ok := PackByID(PackID(s.Pack)); ok {
		d.Pack = PackID(s.Pack)
		if s.Layout != "" {
			d.Layout = Layout(s.Layout)
		}
	}
	// The agreement counts only if it is still the same text.
	d.EULASha256 = s.EULASha256
	d.EULAAccept = s.EULAAccept && s.EULASha256 != ""
	d.EULAAtEnd = d.EULAAccept
	n := s.Network
	d.Network.Mode = firstNonEmpty(n.Mode, d.Network.Mode)
	if hasNIC(d.Hardware, n.MgmtNIC) {
		d.Network.MgmtNIC = n.MgmtNIC
	}
	if hasNIC(d.Hardware, n.DataNIC) {
		d.Network.DataNIC = n.DataNIC
	}
	d.Network.MgmtAddr, d.Network.DataAddr, d.Network.Gateway = n.MgmtAddr, n.DataAddr, n.Gateway
	d.Network.DNS, d.Network.VLAN = n.DNS, n.VLAN
	d.Network.InternetVia = firstNonEmpty(n.InternetVia, d.Network.InternetVia)
	d.Network.ProxyURL, d.Network.ProxyUser = n.ProxyURL, n.ProxyUser
	if s.Identity.Timezone != "" || s.Identity.Hostname != "" {
		d.Identity = s.Identity
	}
	a := s.Accounts
	d.Accounts.AdminUser, d.Accounts.AlertEmail = a.AdminUser, a.AlertEmail
	d.Accounts.ConsoleUser = firstNonEmpty(a.ConsoleUser, d.Accounts.ConsoleUser)
	d.Accounts.SSHKeyOnly, d.Accounts.SSHPubKey = a.SSHKeyOnly, a.SSHPubKey
	if s.Certs.Inspection != "" {
		d.Certs = s.Certs
		d.Certs.AdminUI = normalizeCertsAdminUI(d.Certs.AdminUI)
	}
	st := s.Storage
	d.Storage.DataDisk = st.DataDisk
	if st.RetentionDays > 0 {
		d.Storage.RetentionDays = st.RetentionDays
	}
	d.Storage.RetentionCapPercent = st.RetentionCapPercent
	d.Storage.BackupType = firstNonEmpty(st.BackupType, d.Storage.BackupType)
	d.Storage.BackupPath = firstNonEmpty(st.BackupPath, d.Storage.BackupPath)
	d.Storage.Schedule = firstNonEmpty(st.Schedule, d.Storage.Schedule)
	if st.Keep > 0 {
		d.Storage.Keep = st.Keep
	}
	dir := s.Directory
	d.Directory = DirectoryDraft{Skipped: dir.Skipped, URL: dir.URL, BaseDN: dir.BaseDN, BindUser: dir.BindUser, AdminGroup: dir.AdminGroup}
	d.Alerts = s.Alerts
	if s.Traffic.StartPolicy != "" {
		d.Traffic = s.Traffic
	}

	step := s.Step
	if step < StepWelcome || step > StepReview {
		step = StepWelcome
	}
	if step > StepLicence && !IsCommunityPack(d.Pack) {
		step = StepLicence
	}
	if step > StepAccounts {
		step = StepAccounts
	}
	return d, step
}
