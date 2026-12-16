// Package answers is the versioned answers.yaml schema (doc 24 D-8).
// No secret field exists on File; loaders reject password/token/key names.
package answers

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const CurrentVersion = 1

// File is the on-disk answers document. There is no password, token, or key field.
type File struct {
	Version      int               `yaml:"version"`
	Lang         string            `yaml:"lang"`
	Pack         string            `yaml:"pack"`
	Layout       string            `yaml:"layout"`
	EULA         EULA              `yaml:"eula"`
	Network      Network           `yaml:"network"`
	Identity     Identity          `yaml:"identity"`
	Accounts     Accounts          `yaml:"accounts"`
	Certificates Certificates      `yaml:"certificates"`
	Storage      Storage           `yaml:"storage"`
	Directory    Directory         `yaml:"directory"`
	Alerts       Alerts            `yaml:"alerts"`
	Traffic      Traffic           `yaml:"traffic"`
	Modules      map[string]string `yaml:"modules,omitempty"`
}

type EULA struct {
	AcceptedAt string `yaml:"accepted_at"`
	SHA256     string `yaml:"sha256"`
}

// Bond is an optional L2 bond for a plane (active-backup or 802.3ad only).
type Bond struct {
	Mode    string   `yaml:"mode"`
	Members []string `yaml:"members"`
	Name    string   `yaml:"name,omitempty"` // e.g. bond0; defaults to the plane nic
}

type Plane struct {
	NIC     string `yaml:"nic"`
	Address string `yaml:"address,omitempty"`
	Gateway string `yaml:"gateway,omitempty"`
	DHCP    bool   `yaml:"dhcp,omitempty"`
	MAC     string `yaml:"mac,omitempty"`
	VLAN    int    `yaml:"vlan,omitempty"` // 1–4094
	MTU     int    `yaml:"mtu,omitempty"`  // 1280–9000
	Bond    *Bond  `yaml:"bond,omitempty"`
}

type Network struct {
	Mode       string   `yaml:"mode"`
	Management Plane    `yaml:"management"`
	Data       Plane    `yaml:"data"`
	DNS        []string `yaml:"dns"`
	VLAN       string   `yaml:"vlan,omitempty"` // legacy; prefer Plane.VLAN
	Internet   Internet `yaml:"internet"`
}

type Internet struct {
	Via      string `yaml:"via"`
	URL      string `yaml:"url,omitempty"`
	AuthUser string `yaml:"auth_user,omitempty"`
}

type Identity struct {
	Hostname  string   `yaml:"hostname"`
	AdminFQDN string   `yaml:"admin_fqdn"`
	Timezone  string   `yaml:"timezone"`
	NTP       []string `yaml:"ntp"`
}

type Accounts struct {
	AdminUser   string `yaml:"admin_user"`
	AlertEmail  string `yaml:"alert_email"`
	ConsoleUser string `yaml:"console_user"`
	SSHKeyOnly  bool   `yaml:"ssh_key_only"`
	SSHPubKey   string `yaml:"ssh_pub_key,omitempty"`
}

type Certificates struct {
	Inspection string `yaml:"inspection"`
	AdminUI    string `yaml:"admin_ui"`
}

type Backup struct {
	Type     string `yaml:"type"`
	Path     string `yaml:"path"`
	Schedule string `yaml:"schedule"`
	Keep     int    `yaml:"keep"`
}

type Storage struct {
	DataDisk            string `yaml:"data_disk"`
	RetentionDays       int    `yaml:"retention_days,omitempty"`         // refused by Setup validation: set in Admin UI › Settings › Retention
	RetentionCapPercent int    `yaml:"retention_disk_percent,omitempty"` // refused by Setup validation: no disk-size cap is enforced
	Backup              Backup `yaml:"backup"`
	DiskEncAck          bool   `yaml:"disk_encryption_acknowledged"`
}

type Directory struct {
	Skipped    bool   `yaml:"skipped"`
	URL        string `yaml:"url,omitempty"`
	BaseDN     string `yaml:"base_dn,omitempty"`
	BindUser   string `yaml:"bind_user,omitempty"`
	AdminGroup string `yaml:"admin_group,omitempty"`
}

type Alerts struct {
	Skipped    bool   `yaml:"skipped"`
	SMTPHost   string `yaml:"smtp_host,omitempty"`
	Recipients string `yaml:"recipients,omitempty"`
	SIEMTarget string `yaml:"siem_target,omitempty"`
}

type Traffic struct {
	Agent         bool     `yaml:"agent"`
	ExplicitProxy bool     `yaml:"explicit_proxy"`
	Inspection    bool     `yaml:"inspection"`
	NeverInspect  []string `yaml:"never_inspect"`
	FailMode      string   `yaml:"fail_mode"`
	StartPolicy   string   `yaml:"start_policy"`
	SSHMgmtOnly   bool     `yaml:"ssh_mgmt_only"`
	RemoteSupport bool     `yaml:"remote_support"`
	Updates       string   `yaml:"updates"`
}

var secretKeyFrags = []string{
	"password", "passwd", "secret", "token", "private", "licence_key", "license_key", "api_key", "bind_password",
}

var allowedPasswordPathKeys = map[string]bool{
	"admin_password_file":   true,
	"console_password_file": true,
}

// PasswordPaths are filesystem paths to secrets (never inline values).
type PasswordPaths struct {
	AdminPasswordFile   string `yaml:"admin_password_file,omitempty"`
	ConsolePasswordFile string `yaml:"console_password_file,omitempty"`
}

func isSecretKey(name string) bool {
	n := strings.ToLower(strings.ReplaceAll(name, "-", "_"))
	if allowedPasswordPathKeys[n] {
		return false
	}
	for _, frag := range secretKeyFrags {
		if strings.Contains(n, frag) {
			return true
		}
	}
	return false
}

func walkRejectSecrets(n *yaml.Node, path string) error {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for i, c := range n.Content {
			p := path
			if n.Kind == yaml.SequenceNode {
				p = fmt.Sprintf("%s[%d]", path, i)
			}
			if err := walkRejectSecrets(c, p); err != nil {
				return err
			}
		}
	case yaml.MappingNode:
		for i := 0; i < len(n.Content); i += 2 {
			k := n.Content[i]
			v := n.Content[i+1]
			name := k.Value
			p := name
			if path != "" {
				p = path + "." + name
			}
			if isSecretKey(name) {
				return fmt.Errorf("answers.yaml must not contain secret field %q", p)
			}
			if err := walkRejectSecrets(v, p); err != nil {
				return err
			}
		}
	}
	return nil
}

// Load reads path, rejects secret and unknown fields, and returns a File and password paths.
func Load(path string) (File, PasswordPaths, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return File{}, PasswordPaths{}, err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(raw, &root); err != nil {
		return File{}, PasswordPaths{}, fmt.Errorf("parse answers.yaml: %w", err)
	}
	if err := walkRejectSecrets(&root, ""); err != nil {
		return File{}, PasswordPaths{}, err
	}
	dec := yaml.NewDecoder(strings.NewReader(string(raw)))
	dec.KnownFields(true)
	var wrap struct {
		File          `yaml:",inline"`
		PasswordPaths `yaml:",inline"`
	}
	if err := dec.Decode(&wrap); err != nil {
		return File{}, PasswordPaths{}, fmt.Errorf("unknown or invalid field: %w", err)
	}
	f := wrap.File
	if f.Version != CurrentVersion {
		return File{}, PasswordPaths{}, fmt.Errorf("answers.yaml version %d is not supported (want %d)", f.Version, CurrentVersion)
	}
	return f, wrap.PasswordPaths, nil
}

// Save writes f to path with mode 0600. Secret fields cannot be represented.
func Save(path string, f File) error {
	if f.Version == 0 {
		f.Version = CurrentVersion
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := yaml.Marshal(f)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "answers-*.yaml")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// Example returns a valid document matching the golden D-7 draft (no secrets).
func Example() File {
	return File{
		Version: CurrentVersion,
		Lang:    "en",
		Pack:    "community-standard",
		Layout:  "standard",
		EULA:    EULA{AcceptedAt: time.Date(2026, 11, 2, 10, 0, 0, 0, time.UTC).Format(time.RFC3339), SHA256: "abc"},
		Network: Network{
			Mode:       "linked",
			Management: Plane{NIC: "nic0", Address: "192.0.2.10/24", Gateway: "192.0.2.1"},
			Data:       Plane{NIC: "nic0", Address: "192.0.2.11/24"},
			DNS:        []string{"192.0.2.53"},
			Internet:   Internet{Via: "direct"},
		},
		Identity: Identity{
			Hostname:  "swg01",
			AdminFQDN: "swg.example.test",
			Timezone:  "Africa/Algiers",
			NTP:       []string{"192.0.2.53"},
		},
		Accounts: Accounts{
			AdminUser:   "it.security",
			AlertEmail:  "soc@example.test",
			ConsoleUser: "amastan",
		},
		Certificates: Certificates{Inspection: "generate", AdminUI: "ca-issued"},
		Storage: Storage{
			DataDisk:   "/dev/disk/by-id/data-disk",
			Backup:     Backup{Type: "local", Path: "/var/lib/amastan/backup", Schedule: "0 2 * * *", Keep: 14},
			DiskEncAck: false,
		},
		Directory: Directory{Skipped: true},
		Alerts:    Alerts{Skipped: true},
		Traffic: Traffic{
			Agent: true, ExplicitProxy: true, Inspection: true,
			NeverInspect: []string{"banking", "health", "government"},
			FailMode:     "closed", StartPolicy: "recommended",
			SSHMgmtOnly: true, Updates: "offline",
		},
	}
}
