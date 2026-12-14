package stackenv

import (
	"net/url"
	"strings"
)

// EnsureComposeInterpolation fills .env keys required for docker compose config (never logs values).
func EnsureComposeInterpolation(installRoot string, vars SecretVars) error {
	if vars == nil {
		return nil
	}
	if strings.TrimSpace(vars["ADMIN_UI_SCHEME"]) == "" {
		vars["ADMIN_UI_SCHEME"] = "http"
	}
	// The stack MONGODB_URI is root's: compose interpolates it for the sidecars only. The
	// content workers never get it; their files carry their own account's URI (MongoAccount).
	if strings.TrimSpace(vars["MONGODB_URI"]) == "" {
		if uri := MongoURI(vars["MONGODB_ROOT_USER"], vars["MONGODB_ROOT_PASSWORD"]); uri != "" {
			vars["MONGODB_URI"] = uri
		}
	}
	return nil
}

// MongoURI is the appliance's Mongo connection string. The generated password is
// base64 (+, /, =). url.UserPassword leaves '+' as is (legal in userinfo), but
// pymongo decodes userinfo with unquote_plus, so '+' would arrive as a space and
// every login fails. QueryEscape encodes it as %2B, which both readings decode.
func MongoURI(user, pass string) string {
	user = strings.TrimSpace(user)
	if user == "" || pass == "" {
		return ""
	}
	return "mongodb://" + url.QueryEscape(user) + ":" + url.QueryEscape(pass) +
		"@mongo-rs-0:27017/?replicaSet=rs0&authSource=admin"
}

func setIfEmpty(vars SecretVars, key, val string) {
	if strings.TrimSpace(vars[key]) == "" {
		vars[key] = val
	}
}
