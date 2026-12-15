package tasks

import (
	"regexp"
)

var (
	reBearer     = regexp.MustCompile(`(?i)(bearer\s+)([A-Za-z0-9\-._~+/]+=*)`)
	rePassword   = regexp.MustCompile(`(?i)(password\s*[=:]\s*)(\S+)`)
	rePasswd     = regexp.MustCompile(`(?i)(passwd\s*[=:]\s*)(\S+)`)
	reSecret     = regexp.MustCompile(`(?i)(secret\s*[=:]\s*)(\S+)`)
	reToken      = regexp.MustCompile(`(?i)(token\s*[=:]\s*)(\S+)`)
	reAPIKey     = regexp.MustCompile(`(?i)(api[_-]?key\s*[=:]\s*)(\S+)`)
	reSK         = regexp.MustCompile(`\bsk-(?:live|test|proj)-[A-Za-z0-9_\-]{8,}\b`)
	reAKIA       = regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)
	rePrivateKey = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----`)
)

var excludedRedactKeys = map[string]struct{}{
	"id":         {},
	"state":      {},
	"kind":       {},
	"started_at": {},
	"updated_at": {},
	"ended_at":   {},
	"started_by": {},
	"source":     {},
	"key":        {},
}

// RedactFreeText replaces secret-looking substrings with ***.
func RedactFreeText(s string) string {
	out := s
	out = reBearer.ReplaceAllString(out, "${1}***")
	out = rePassword.ReplaceAllString(out, "${1}***")
	out = rePasswd.ReplaceAllString(out, "${1}***")
	out = reSecret.ReplaceAllString(out, "${1}***")
	out = reToken.ReplaceAllString(out, "${1}***")
	out = reAPIKey.ReplaceAllString(out, "${1}***")
	out = reSK.ReplaceAllString(out, "***")
	out = reAKIA.ReplaceAllString(out, "***")
	out = rePrivateKey.ReplaceAllString(out, "***")
	return out
}

func redactI18n(n *I18n) {
	if n == nil || n.Params == nil {
		return
	}
	n.Params = redactStringLeavesMap(n.Params)
}

func redactStringLeaves(v any, parentKey string) any {
	switch x := v.(type) {
	case string:
		if _, skip := excludedRedactKeys[parentKey]; skip {
			return x
		}
		return RedactFreeText(x)
	case map[string]any:
		return redactStringLeavesMap(x)
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactStringLeaves(item, parentKey)
		}
		return out
	default:
		return v
	}
}

func redactStringLeavesMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		out[k] = redactStringLeaves(v, k)
	}
	return out
}

// RedactRecord mutates free-text fields on the record before persistence or display.
func RedactRecord(rec *Record) {
	if rec == nil {
		return
	}
	redactI18n(&rec.Title)
	redactI18n(rec.Now)
	redactI18n(rec.WaitingOn)
	if rec.Error != nil {
		rec.Error.Detail = RedactFreeText(rec.Error.Detail)
		redactI18n(rec.Error.Next)
	}
	for i := range rec.Steps {
		if rec.Steps[i].Name != nil {
			redactI18n(rec.Steps[i].Name)
		}
		if rec.Steps[i].NameKey != "" {
			rec.Steps[i].NameKey = RedactFreeText(rec.Steps[i].NameKey)
		}
	}
	if rec.Measure != nil {
		rec.Measure.Unit = RedactFreeText(rec.Measure.Unit)
	}
	if rec.Result != nil {
		rec.Result = redactStringLeavesMap(rec.Result)
	}
	if rec.Scope != nil {
		rec.Scope = redactStringLeavesMap(rec.Scope)
	}
}
