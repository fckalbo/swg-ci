package software

import "strings"

func classifyBrowser(keyName, display string) string {
	blob := strings.ToLower(keyName + " " + display)
	switch {
	case strings.Contains(blob, "google chrome"):
		return "chrome"
	case strings.Contains(blob, "microsoft edge"):
		return "edge"
	case strings.Contains(blob, "mozilla firefox"):
		return "firefox"
	case strings.Contains(blob, "brave"):
		return "brave"
	default:
		return ""
	}
}
