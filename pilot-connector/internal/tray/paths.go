package tray

import (
	"os"
	"path/filepath"
)

// UserDirName is the one folder under the state folder that the interactive user may write
// (W6F-INSTALL-R5, F-227). The installer locks the state folder: SYSTEM and Administrators write,
// Users read, because the service trusts state.json. It creates this folder for the tray's own
// files (its open-ui request, tray.log); the service reads nothing from it.
// SWG-Agent-Common.ps1 $script:SWGUserDirName must be the same name.
const UserDirName = "user"

func stateDir() string {
	if d := os.Getenv("PILOT_STATE_DIR"); d != "" {
		return d
	}
	return `C:\ProgramData\AI-SWG\pilot`
}

func userDir() string {
	return filepath.Join(stateDir(), UserDirName)
}

func trayLogPath() string {
	return filepath.Join(userDir(), "tray.log")
}

func openRequestPath() string {
	return filepath.Join(userDir(), "open-ui")
}

// openTrayLog opens tray.log in the user folder, or returns nil (the tray then logs nowhere).
func openTrayLog() *os.File {
	_ = os.MkdirAll(userDir(), 0o755)
	f, err := os.OpenFile(trayLogPath(), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		return nil
	}
	return f
}

// writeOpenRequest asks the running tray (watchOpenRequest) to open its window.
func writeOpenRequest(kind string) error {
	_ = os.MkdirAll(userDir(), 0o755)
	return os.WriteFile(openRequestPath(), []byte(kind), 0o644)
}
