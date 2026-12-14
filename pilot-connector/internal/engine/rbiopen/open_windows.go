//go:build windows

package rbiopen

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/osuser"
)

func edgePath() string {
	candidates := []string{
		filepath.Join(os.Getenv("ProgramFiles(x86)"), `Microsoft\Edge\Application\msedge.exe`),
		filepath.Join(os.Getenv("ProgramFiles"), `Microsoft\Edge\Application\msedge.exe`),
		`C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`,
		`C:\Program Files\Microsoft\Edge\Application\msedge.exe`,
	}
	for _, p := range candidates {
		if p == "" {
			continue
		}
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	return ""
}

func taskUserID() string {
	u := strings.TrimSpace(osuser.Interactive())
	if u == "" {
		return "Administrateur"
	}
	// Prefer the SAM account name for ScheduledTaskPrincipal.
	if i := strings.LastIndex(u, `\`); i >= 0 && i+1 < len(u) {
		return u[i+1:]
	}
	return u
}

// OpenHTTPS opens a https Kasm launch URL in the interactive user's browser.
//
// The agent service runs as LocalSystem in Session 0. `schtasks /Create` as
// SYSTEM leaves the task running as the machine account (Last Result never
// fires for the console user). Register a one-shot Interactive task as the
// console user via PowerShell (same pattern as lab open-win11-kasm scripts).
func OpenHTTPS(url string) error {
	u := strings.TrimSpace(url)
	if !strings.HasPrefix(u, "https://") && !strings.HasPrefix(u, "http://") {
		return fmt.Errorf("rbiopen: refusing non-http url")
	}
	safe := strings.ReplaceAll(u, `"`, "")
	dir := filepath.Join(os.Getenv("ProgramData"), "AI-SWG", "pilot")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		dir = os.TempDir()
	}
	cmdPath := filepath.Join(dir, "swg-rbi-launch.cmd")
	edge := edgePath()
	var body string
	if edge != "" {
		body = fmt.Sprintf("@echo off\r\n\"%s\" --new-window --start-maximized \"%s\"\r\n", edge, safe)
	} else {
		body = "@echo off\r\nstart \"\" \"" + safe + "\"\r\n"
	}
	if err := os.WriteFile(cmdPath, []byte(body), 0o644); err != nil {
		return fmt.Errorf("rbiopen: write launch cmd: %w", err)
	}

	userID := taskUserID()
	// Escape for PowerShell single-quoted strings.
	cmdPS := strings.ReplaceAll(cmdPath, "'", "''")
	userPS := strings.ReplaceAll(userID, "'", "''")
	ps := fmt.Sprintf(`$ErrorActionPreference='Stop';
$action=New-ScheduledTaskAction -Execute 'cmd.exe' -Argument '/c "%s"';
$prin=New-ScheduledTaskPrincipal -UserId '%s' -LogonType Interactive -RunLevel Limited;
Unregister-ScheduledTask -TaskName 'SWG-RBI-Launch' -Confirm:$false -ErrorAction SilentlyContinue;
Register-ScheduledTask -TaskName 'SWG-RBI-Launch' -Action $action -Principal $prin -Force | Out-Null;
Start-ScheduledTask -TaskName 'SWG-RBI-Launch';
`, cmdPS, userPS)

	out, err := exec.Command("powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps).CombinedOutput()
	if err != nil {
		return fmt.Errorf("rbiopen: scheduled task: %w (%s)", err, strings.TrimSpace(string(out)))
	}
	return nil
}
