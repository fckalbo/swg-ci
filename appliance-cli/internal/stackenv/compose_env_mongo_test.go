package stackenv

import (
	"net/url"
	"strings"
	"testing"
)

// unquotePlus is how pymongo decodes the userinfo of a mongodb:// URI.
func unquotePlus(t *testing.T, s string) string {
	t.Helper()
	v, err := url.QueryUnescape(s)
	if err != nil {
		t.Fatalf("unescape %q: %v", s, err)
	}
	return v
}

func TestMongoURIPasswordSurvivesPymongoDecoding(t *testing.T) {
	// Generated passwords are base64: '+', '/' and '=' all occur.
	const pass = "a+b/c=d+=="
	vars := SecretVars{"MONGODB_ROOT_USER": "swg_admin", "MONGODB_ROOT_PASSWORD": pass}
	if err := EnsureComposeInterpolation(t.TempDir(), vars); err != nil {
		t.Fatal(err)
	}
	uri := vars["MONGODB_URI"]
	rest := strings.TrimPrefix(uri, "mongodb://")
	userinfo := rest[:strings.LastIndex(rest, "@")]
	_, encPass, ok := strings.Cut(userinfo, ":")
	if !ok {
		t.Fatalf("no password in %q", uri)
	}
	if got := unquotePlus(t, encPass); got != pass {
		t.Fatalf("pymongo would send %q, Mongo has %q", got, pass)
	}
	if !strings.HasSuffix(uri, "@mongo-rs-0:27017/?replicaSet=rs0&authSource=admin") {
		t.Fatalf("unexpected host/query in %q", uri)
	}
}
