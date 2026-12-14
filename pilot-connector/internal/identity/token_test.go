package identity

import (
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"
)

func TestShouldRefreshToken(t *testing.T) {
	now := time.Date(2026, 10, 22, 21, 0, 0, 0, time.UTC)
	far := jwtWithExp(now.Add(200 * 24 * time.Hour).Unix())
	soon := jwtWithExp(now.Add(2 * 24 * time.Hour).Unix())
	if ShouldRefreshToken(far, now, 7*24*time.Hour) {
		t.Fatal("365d-class token should not refresh")
	}
	if !ShouldRefreshToken(soon, now, 7*24*time.Hour) {
		t.Fatal("token inside 7d skew should refresh")
	}
	t.Setenv("PILOT_FORCE_TOKEN_REFRESH", "1")
	if !ShouldRefreshToken(far, now, 7*24*time.Hour) {
		t.Fatal("force env should refresh")
	}
}

func jwtWithExp(exp int64) string {
	payload, _ := json.Marshal(map[string]int64{"exp": exp})
	return "eyJhbGciOiJub25lIn0." + base64.RawURLEncoding.EncodeToString(payload) + ".x"
}
