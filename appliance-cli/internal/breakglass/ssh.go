package breakglass

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

var sshUnits = []string{"ssh.socket", "ssh.service"}

func appendSSHControlLog(line string) {
	logPath := ResolveSSHControlLog()
	if logPath == "" {
		return
	}
	f, err := os.OpenFile(logPath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	_, _ = f.WriteString(line + "\n")
}

func runSystemctl(args ...string) error {
	logPath := ResolveSSHControlLog()
	if logPath != "" {
		appendSSHControlLog("systemctl " + strings.Join(args, " "))
		return nil
	}
	cmd := execFixed(resolveSystemctl(), args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func runPkillUser(username string) error {
	logPath := ResolveSSHControlLog()
	if logPath != "" {
		appendSSHControlLog("pkill-user " + username)
		return nil
	}
	_ = execFixed(resolveLoginctl(), "terminate-user", username).Run()
	_ = execFixed(resolvePkill(), "-u", username).Run()
	return nil
}

// OpenSSH installs authorized_keys, limits sshd to the management address and
// starts ssh (Ubuntu 24.04: socket activation).
func OpenSSH(authorizedLine, mgmtIP string) error {
	if err := writeListenConfig(mgmtIP); err != nil {
		return fmt.Errorf("listen address: %w", err)
	}
	akDir := ResolveAuthorizedKeysDir()
	if err := os.MkdirAll(akDir, authorizedKeysDirMode); err != nil {
		return err
	}
	_ = os.Chmod(akDir, authorizedKeysDirMode)
	akPath := ResolveAuthorizedKeysPath()
	if err := os.WriteFile(akPath, []byte(authorizedLine+"\n"), authorizedKeysMode); err != nil {
		return err
	}
	_ = os.Chmod(akPath, authorizedKeysMode)
	_ = os.Remove(legacyHomeAuthorizedKeys)
	for _, u := range sshUnits {
		if err := runSystemctl("unmask", u); err != nil {
			return fmt.Errorf("unmask %s: %w", u, err)
		}
	}
	if err := runSystemctl("start", "ssh.socket"); err != nil {
		return fmt.Errorf("start ssh.socket: %w", err)
	}
	if err := runSystemctl("start", "ssh.service"); err != nil {
		return fmt.Errorf("start ssh.service: %w", err)
	}
	return nil
}

// CloseSSH removes keys, masks ssh units, kills support sessions.
func CloseSSH() error {
	_ = os.Remove(ResolveAuthorizedKeysPath())
	_ = os.Remove(legacyHomeAuthorizedKeys)
	_ = runPkillUser("amastan-support")
	for _, u := range sshUnits {
		_ = runSystemctl("stop", u)
		if err := runSystemctl("mask", u); err != nil {
			return fmt.Errorf("mask %s: %w", u, err)
		}
	}
	return nil
}

// ScheduleExpireTimer writes a drop-in timer for not_after and reloads systemd.
func ScheduleExpireTimer(notAfterRFC3339 string) error {
	logPath := ResolveSSHControlLog()
	if logPath != "" {
		appendSSHControlLog("schedule-expire " + notAfterRFC3339)
		return nil
	}
	dropinDir := "/etc/systemd/system/amastan-breakglass-expire.timer.d"
	if err := os.MkdirAll(dropinDir, 0o755); err != nil {
		return err
	}
	body, err := expireTimerDropin(notAfterRFC3339)
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dropinDir, "not-after.conf"), []byte(body), 0o644); err != nil {
		return err
	}
	_ = runSystemctl("daemon-reload")
	_ = runSystemctl("enable", "--now", "amastan-breakglass-expire.timer")
	return nil
}

// expireTimerDropin is the timer drop-in that fires at not_after. not_after is
// UTC; OnCalendar without a zone is read in the box's local time (Setup sets the
// timezone), which would close the window hours early or late.
func expireTimerDropin(notAfterRFC3339 string) (string, error) {
	na, err := time.Parse(time.RFC3339, notAfterRFC3339)
	if err != nil {
		return "", err
	}
	cal := na.UTC().Format("2006-01-02 15:04:05") + " UTC"
	return "[Timer]\nOnCalendar=\nOnCalendar=" + cal + "\nPersistent=true\n", nil
}

// ClearExpireTimer removes dynamic drop-in.
func ClearExpireTimer() error {
	logPath := ResolveSSHControlLog()
	if logPath != "" {
		appendSSHControlLog("clear-expire-timer")
		return nil
	}
	_ = os.Remove("/etc/systemd/system/amastan-breakglass-expire.timer.d/not-after.conf")
	_ = runSystemctl("disable", "--now", "amastan-breakglass-expire.timer")
	_ = runSystemctl("daemon-reload")
	return nil
}
