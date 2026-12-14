package controlplane

import (
	"fmt"
	"net/url"
	"strings"
)

// ValidateBaseURL applies the same shape rules as sidecar control_plane_url. It names no host:
// the appliance refuses its own management address before it signs a control-plane URL
// (sidecar/app/control_plane_url.py), and the agent only follows an address the pinned box key
// signed (reconcile.go maybeMigrate).
func ValidateBaseURL(raw string) (string, error) {
	text := strings.TrimSpace(raw)
	if text == "" {
		return "", fmt.Errorf("empty")
	}
	u, err := url.Parse(text)
	if err != nil || u.Scheme == "" {
		return "", fmt.Errorf("url")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("scheme")
	}
	if u.User != nil || strings.Contains(u.Host, "@") {
		return "", fmt.Errorf("userinfo")
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", fmt.Errorf("host")
	}
	port := u.Port()
	if port == "" {
		if u.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	if port == "8080" {
		return "", fmt.Errorf("forbidden_port")
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("path")
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("extra")
	}
	return u.Scheme + "://" + host + ":" + port, nil
}

// ValidateRetargetURL is ValidateBaseURL for a control_plane_url taken from desired state: https
// only (F-002). Enrolment itself stays http://<data>:8010; a retarget never goes to plain HTTP,
// where a forged answer could keep the control plane.
func ValidateRetargetURL(raw string) (string, error) {
	normalized, err := ValidateBaseURL(raw)
	if err != nil {
		return "", err
	}
	if !strings.HasPrefix(normalized, "https://") {
		return "", fmt.Errorf("scheme_not_https")
	}
	return normalized, nil
}

// EqualBaseURL is true when both normalize to the same scheme://host:port.
func EqualBaseURL(a, b string) bool {
	na, errA := ValidateBaseURL(a)
	nb, errB := ValidateBaseURL(b)
	if errA != nil || errB != nil {
		return strings.EqualFold(strings.TrimRight(strings.TrimSpace(a), "/"), strings.TrimRight(strings.TrimSpace(b), "/"))
	}
	return strings.EqualFold(na, nb)
}
