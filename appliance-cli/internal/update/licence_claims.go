package update

// Licence claims as the sidecar accepts them (sidecar/app/licensing/schema.py LicensePayload,
// validated with pydantic after the signature check; entitlements.community_standard_allowed).
// The host probe accepts only a strict subset: JSON types exactly as declared, no coercion
// ("123" for an int, 1 for a bool), so it never passes a payload the sidecar refuses.
//
// Not mirrored: the revocation list (revocation.py reads /config/license/revoked.json, which the
// appliance compose does not mount, so the sidecar has no list either) and the sealed-image
// fallback rules (the probe already refuses unknown and lab key ids).

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

const communityStandardMaxUsers = 25 // schema.COMMUNITY_MAX_USERS, entitlements O1

var licencePackRE = regexp.MustCompile(`^[A-Za-z0-9_-]*$`)

type licenceClaims struct {
	LicID     string
	IssuedAt  int64
	ExpiresAt int64
}

// Fields LicensePayload declares as str with a default: absent is fine, present must be a string.
var licenceStringClaims = []string{"deployment_id", "customer_name", "customer_id", "order_ref",
	"support_tier", "renewal_contact", "tenant_id", "pack_type", "issuer", "jti"}

// Fields declared int = Field(default=..., ge=1).
var licencePositiveIntClaims = []string{"max_users", "max_tenants", "max_endpoints"}

func claimInt(v any) (int64, bool) {
	n, ok := v.(json.Number)
	if !ok || !jsonIntegerRE.MatchString(n.String()) {
		return 0, false
	}
	i, err := strconv.ParseInt(n.String(), 10, 64)
	return i, err == nil
}

func validateLicenceClaims(p map[string]any) (licenceClaims, error) {
	var c licenceClaims
	lic, ok := p["lic_id"].(string)
	if !ok || strings.TrimSpace(lic) == "" {
		return c, fmt.Errorf("lic_id missing or not a string")
	}
	c.LicID = lic
	for _, k := range []string{"issued_at", "expires_at"} {
		v, present := p[k]
		if !present {
			return c, fmt.Errorf("%s missing", k)
		}
		i, ok := claimInt(v)
		if !ok {
			return c, fmt.Errorf("%s is not an integer", k)
		}
		if k == "issued_at" {
			c.IssuedAt = i
		} else {
			c.ExpiresAt = i
		}
	}
	if v, present := p["grace_until"]; present && v != nil {
		if _, ok := claimInt(v); !ok {
			return c, fmt.Errorf("grace_until is not an integer")
		}
	}
	for _, k := range licenceStringClaims {
		if v, present := p[k]; present {
			if _, ok := v.(string); !ok {
				return c, fmt.Errorf("%s is not a string", k)
			}
		}
	}
	maxUsers := int64(communityStandardMaxUsers) // schema default
	for _, k := range licencePositiveIntClaims {
		if v, present := p[k]; present {
			i, ok := claimInt(v)
			if !ok || i < 1 {
				return c, fmt.Errorf("%s is not an integer >= 1", k)
			}
			if k == "max_users" {
				maxUsers = i
			}
		}
	}
	for _, k := range []string{"enabled_features", "addons"} {
		if v, present := p[k]; present {
			switch v.(type) {
			case nil, string, []any:
			default:
				return c, fmt.Errorf("%s is not a list", k)
			}
		}
	}
	if v, present := p["feature_limits"]; present {
		if _, ok := v.(map[string]any); !ok {
			return c, fmt.Errorf("feature_limits is not an object")
		}
	}
	if v, present := p["trial"]; present {
		if _, ok := v.(bool); !ok {
			return c, fmt.Errorf("trial is not a boolean")
		}
	}
	pack, _ := p["pack_type"].(string)
	// Python's strip()/lower() differ from Go's on some non-ASCII and control characters: refuse any
	// pack_type that is not plain ASCII so the community_standard seat rule cannot be dodged.
	if !licencePackRE.MatchString(pack) {
		return c, fmt.Errorf("pack_type %q is not a plain pack name", pack)
	}
	if normalizeLicencePack(pack) == "community_standard" && maxUsers > communityStandardMaxUsers {
		return c, fmt.Errorf("Community Standard licences allow at most %d seats (token claims %d)", communityStandardMaxUsers, maxUsers)
	}
	return c, nil
}

// normalizeLicencePack is entitlements.normalize_pack_type.
func normalizeLicencePack(raw string) string {
	lower := strings.ToLower(strings.TrimSpace(raw))
	key := strings.ReplaceAll(lower, "-", "_")
	switch key {
	case "community_lite", "community_standard", "business", "company", "commercial":
		return key
	}
	aliases := map[string]string{
		"community-lite": "community_lite", "community-standard": "community_standard",
		"community": "community_lite", "oss": "community_lite", "business": "business", "company": "company",
	}
	if a, ok := aliases[lower]; ok {
		return a
	}
	return key
}
