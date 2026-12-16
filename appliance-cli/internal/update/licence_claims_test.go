package update

// Review P2 (PR #276): the Community licence gate must require the claims the sidecar requires
// (schema.LicensePayload: lic_id, issued_at, expires_at; typed optional fields) and apply its
// Community Standard seat rule (entitlements.community_standard_allowed).

import (
	"testing"
)

func TestLicenceClaimsMatchSidecar(t *testing.T) {
	iat, exp := licenceTimes()
	base := func() map[string]any {
		return map[string]any{"lic_id": "lic-test", "deployment_id": "default", "issued_at": iat,
			"expires_at": exp, "jti": "jti-1", "pack_type": "community_standard"}
	}
	with := func(k string, v any) map[string]any {
		p := base()
		p[k] = v
		return p
	}
	without := func(k string) map[string]any {
		p := base()
		delete(p, k)
		return p
	}
	refuse := map[string]map[string]any{
		// Required by LicensePayload (no default): the sidecar refuses these.
		"no_issued_at":     without("issued_at"),
		"null_issued_at":   with("issued_at", nil),
		"no_expires_at":    without("expires_at"),
		"no_lic_id":        without("lic_id"),
		"lic_id_number":    with("lic_id", 7),
		"issued_at_list":   with("issued_at", []any{1}),
		"issued_at_object": with("issued_at", map[string]any{"t": 1}),
		"max_users_zero":   with("max_users", 0),
		"max_tenants_neg":  with("max_tenants", -1),
		"jti_null":         with("jti", nil),
		"deployment_int":   with("deployment_id", 5),
		"grace_until_text": with("grace_until", "soon"),
		"feature_limits":   with("feature_limits", []any{"x"}),
		"features_number":  with("enabled_features", 5),
		// community_standard_allowed: at most 25 seats, whatever the pack spelling.
		"cs_26_seats":       with("max_users", 26),
		"cs_alias_26_seats": func() map[string]any { p := with("max_users", 26); p["pack_type"] = "community-standard"; return p }(),
		"cs_upper_26_seats": func() map[string]any { p := with("max_users", 26); p["pack_type"] = "COMMUNITY_STANDARD"; return p }(),
		// Stricter than pydantic's lax coercion (never accepts more than the sidecar).
		"issued_at_string": with("issued_at", "1797448548"),
		"trial_int":        with("trial", 1),
		"max_users_string": with("max_users", "30"),
		"pack_control_chr": func() map[string]any {
			p := with("max_users", 5000)
			p["pack_type"] = "\x1ccommunity_standard"
			return p
		}(),
	}
	for name, payload := range refuse {
		t.Run("refuse_"+name, func(t *testing.T) {
			root, priv := communityLicenceRoot(t)
			installLicenceToken(t, root, mintToken(t, priv, testLicenceKid, payload))
			if ok, detail := DefaultDeps().LicenceOK(); ok {
				t.Fatalf("payload %v accepted (%s), want refuse", payload, detail)
			}
		})
	}
	accept := map[string]map[string]any{
		"minimal":         {"lic_id": "lic-x", "issued_at": iat, "expires_at": exp},
		"cs_25_seats":     with("max_users", 25),
		"business_100":    func() map[string]any { p := with("max_users", 100); p["pack_type"] = "business"; return p }(),
		"grace_null":      with("grace_until", nil),
		"features_string": with("enabled_features", "dlp_scanning"),
		"unknown_field":   with("future_claim", map[string]any{"a": []any{1, true, nil}}),
		"vendor_shape": func() map[string]any {
			p := base()
			for k, v := range map[string]any{"customer_name": "X", "customer_id": "cus-1", "tenant_id": "global",
				"grace_until": exp + 30*86400, "max_users": 25, "max_tenants": 1, "max_endpoints": 25,
				"enabled_features": []any{"category_blocking"}, "trial": false, "issuer": "amastan-vendor",
				"feature_limits": map[string]any{}, "addons": nil} {
				p[k] = v
			}
			return p
		}(),
		"expired_reported": with("expires_at", iat-86400),
	}
	for name, payload := range accept {
		t.Run("accept_"+name, func(t *testing.T) {
			root, priv := communityLicenceRoot(t)
			installLicenceToken(t, root, mintToken(t, priv, testLicenceKid, payload))
			if ok, detail := DefaultDeps().LicenceOK(); !ok {
				t.Fatalf("payload %v refused: %s", payload, detail)
			}
		})
	}
}
