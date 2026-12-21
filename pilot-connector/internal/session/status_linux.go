//go:build linux

package session

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// Honesty codes of the session area (heartbeat telemetry.refused). The service accepts only
// these from a helper (the helper runs as the user, so its words are filtered).
const (
	CodeNoGraphicalSession = ipc.SessionCodePrefix + "no_graphical_session" // no X11/Wayland display in this session
	CodeNoDialog           = ipc.SessionCodePrefix + "no_dialog"            // zenity missing: justify falls back, no enrol window
	CodeNoNotifications    = ipc.SessionCodePrefix + "no_notifications"     // notify-send missing
	CodeTrayNoHost         = ipc.SessionCodePrefix + "tray_no_host"         // no StatusNotifierItem host (stock GNOME, Debian)
	CodeTrayNotBuilt       = ipc.SessionCodePrefix + "tray_not_built"       // a host is there, this build draws no tray icon
)

// HelperCodes is every code a helper may report.
var HelperCodes = []string{CodeNoGraphicalSession, CodeNoDialog, CodeNoNotifications, CodeTrayNoHost, CodeTrayNotBuilt}

// StatusWindow is the only status display this build has: a status window and notifications.
const StatusWindow = "status_window"

// Tray reasons (SessionHello.TrayReason).
const (
	TrayNoHost   = "no_host"
	TrayNotBuilt = "not_built"
)

const helloVersion = 1

// Env is what the helper found in its session.
type Env struct {
	Hello         ipc.SessionHello
	Display       bool
	Dialogs       bool // zenity
	Notifications bool // notify-send
}

// sniWatcher is the D-Bus name a StatusNotifierItem host owns (KDE, GNOME with the AppIndicator
// extension: Ubuntu ships it; stock GNOME on Debian has none).
const sniWatcher = "org.kde.StatusNotifierWatcher"

// sniHost asks the session bus whether a StatusNotifierItem host is there. When it cannot ask, the
// answer is no: a check that cannot verify does not count.
func sniHost(ctx context.Context, sys Sys) bool {
	if !sys.Have(gdbusTool) {
		return false
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	res, err := sys.Run(ctx, Cmd{Path: gdbusTool, Args: []string{"call", "--session",
		"--dest", "org.freedesktop.DBus", "--object-path", "/org/freedesktop/DBus",
		"--method", "org.freedesktop.DBus.NameHasOwner", sniWatcher}})
	return err == nil && res.Exit == 0 && strings.Contains(string(res.Stdout), "true")
}

// Detect looks at the session: display server, dialog and notification tools, a tray host.
func Detect(ctx context.Context, sys Sys) Env {
	e := Env{Hello: ipc.SessionHello{Version: helloVersion, Status: StatusWindow}}
	wayland, x11 := sys.Getenv("WAYLAND_DISPLAY") != "", sys.Getenv("DISPLAY") != ""
	e.Display = wayland || x11
	switch t := strings.ToLower(strings.TrimSpace(sys.Getenv("XDG_SESSION_TYPE"))); {
	case !e.Display:
	case t == "wayland" || t == "x11":
		e.Hello.SessionType = t
	case wayland:
		e.Hello.SessionType = "wayland"
	default:
		e.Hello.SessionType = "x11"
	}
	var codes []string
	if !e.Display {
		codes = append(codes, CodeNoGraphicalSession)
	}
	e.Dialogs = sys.Have(zenityTool)
	if !e.Dialogs {
		codes = append(codes, CodeNoDialog)
	}
	e.Notifications = sys.Have(notifyTool)
	if !e.Notifications {
		codes = append(codes, CodeNoNotifications)
	}
	if e.Display && sniHost(ctx, sys) {
		e.Hello.TrayReason = TrayNotBuilt
		codes = append(codes, CodeTrayNotBuilt)
	} else {
		e.Hello.TrayReason = TrayNoHost
		codes = append(codes, CodeTrayNoHost)
	}
	sort.Strings(codes)
	e.Hello.Codes = codes
	return e
}

func yesNo(l Lang, b bool) string {
	if b {
		return l.T("status.yes")
	}
	return l.T("status.no")
}

// StatusText is the status window's text. health is nil when the service did not answer (why).
func StatusText(l Lang, env Env, health *ipc.HealthBody, why error) string {
	var b strings.Builder
	line := func(s string) { b.WriteString(s); b.WriteString("\n") }
	line(l.T("status.title"))
	line("")
	if health == nil {
		reason := "no answer"
		if why != nil {
			reason = why.Error()
		}
		line(l.T("status.serviceOff", reason))
	} else {
		overall := health.Overall
		if overall == "" {
			overall = "unknown"
		}
		line(l.T("status.serviceOK", overall))
		if health.DeviceID == "" {
			line(l.T("status.notEnrolled"))
		} else {
			line(l.T("status.enrolled", health.DeviceID))
			if health.Server != "" {
				line(l.T("status.appliance", health.Server))
			}
			line(l.T("status.proxy", yesNo(l, health.ProxyOK)))
			line(l.T("status.ca", yesNo(l, health.CAOK)))
			line(l.T("status.dns", yesNo(l, health.DNSOK)))
			line(l.T("status.browser", yesNo(l, health.BrowserOK)))
			hb := health.LastHeartbeat
			if hb == "" {
				hb = l.T("status.never")
			}
			line(l.T("status.heartbeat", hb))
		}
	}
	line("")
	if env.Display {
		line(l.T("status.session", env.Hello.SessionType))
	} else {
		line(l.T("status.noSession"))
	}
	if env.Hello.TrayReason == TrayNotBuilt {
		line(l.T("status.trayNotBuilt"))
	} else {
		line(l.T("status.trayNoHost"))
	}
	if len(env.Hello.Codes) > 0 {
		line(l.T("status.limits", strings.Join(env.Hello.Codes, ", ")))
	}
	return b.String()
}

// zenityEnv: zenity's own buttons and the window direction follow LANGUAGE (GTK takes right to
// left from its Arabic translation, when the desktop has it installed).
func zenityEnv(l Lang) []string { return []string{"LANGUAGE=" + string(l)} }

// showText opens a read-only text window with text on stdin (no markup is parsed), or prints the
// text when no window can be shown.
func showText(ctx context.Context, sys Sys, env Env, l Lang, title, text string, fallback func(string)) {
	if env.Display && env.Dialogs {
		if _, err := sys.Run(ctx, Cmd{Path: zenityTool, Env: zenityEnv(l), Stdin: []byte(text),
			Args: []string{"--text-info", "--title=" + title, "--width=560", "--height=420"}}); err == nil {
			return
		}
	}
	fallback(text)
}

// message shows an info or error dialog with plain text (--no-markup).
func message(ctx context.Context, sys Sys, env Env, l Lang, kind, title, text string, fallback func(string)) {
	if env.Display && env.Dialogs {
		if _, err := sys.Run(ctx, Cmd{Path: zenityTool, Env: zenityEnv(l),
			Args: []string{"--" + kind, "--no-markup", "--width=480", "--title=" + title, "--text=" + text}}); err == nil {
			return
		}
	}
	fallback(text)
}

// notify sends a desktop notification. notify-send parses a little markup in the body, so the
// body is escaped.
func notify(ctx context.Context, sys Sys, env Env, l Lang, body string) {
	if !env.Display || !env.Notifications {
		return
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	_, _ = sys.Run(ctx, Cmd{Path: notifyTool, Env: zenityEnv(l),
		Args: []string{"--app-name=" + l.T("app.name"), "--", l.T("app.name"), escapeMarkup(body)}})
}

var markupEscaper = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;")

func escapeMarkup(s string) string { return markupEscaper.Replace(s) }

// plain keeps printable text only (no control characters except newlines) and at most max runes.
func plain(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range s {
		if n >= max {
			break
		}
		if r == '\n' || r >= 0x20 && r != 0x7f && !(r >= 0x80 && r < 0xa0) {
			b.WriteRune(r)
			n++
		}
	}
	return b.String()
}
