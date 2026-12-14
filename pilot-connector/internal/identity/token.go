package identity

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"strings"
	"time"
)

const defaultRefreshSkew = 7 * 24 * time.Hour

// TokenExpiresAt reads exp from an unverified JWT payload.
func TokenExpiresAt(tok string) (time.Time, bool) {
	parts := strings.Split(tok, ".")
	if len(parts) < 2 {
		return time.Time{}, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(raw, &claims); err != nil || claims.Exp == 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Exp, 0).UTC(), true
}

// ShouldRefreshToken is true when remaining life is below skew (7d of a 30d JWT), or force env is set.
func ShouldRefreshToken(tok string, now time.Time, skew time.Duration) bool {
	if ForceRefreshRequested() {
		return true
	}
	if skew <= 0 {
		skew = defaultRefreshSkew
	}
	exp, ok := TokenExpiresAt(tok)
	if !ok {
		return false
	}
	return !exp.After(now.UTC().Add(skew))
}

// ForceRefreshRequested is the lab knob PILOT_FORCE_TOKEN_REFRESH=1.
func ForceRefreshRequested() bool {
	v := strings.ToLower(strings.TrimSpace(os.Getenv("PILOT_FORCE_TOKEN_REFRESH")))
	return v == "1" || v == "true" || v == "yes"
}
