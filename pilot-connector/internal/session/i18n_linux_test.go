//go:build linux

package session

import (
	"regexp"
	"strings"
	"testing"
	"unicode"
)

// W7-LINUX L4 item 6 / parity row 23: the first-run window and the helper's texts in en, fr and
// ar; Arabic right to left with addresses, URLs, codes and numbers kept left to right.

func TestEveryTextInAllThreeLanguages(t *testing.T) {
	ph := regexp.MustCompile(`%[sdv]`)
	for key, row := range texts {
		for i, s := range row {
			if strings.TrimSpace(s) == "" {
				t.Errorf("%s[%d] is empty", key, i)
			}
			if len(ph.FindAllString(s, -1)) != len(ph.FindAllString(row[0], -1)) {
				t.Errorf("%s[%d] has another number of %%s than English", key, i)
			}
		}
		if row[1] == row[0] || row[2] == row[0] {
			t.Errorf("%s: French or Arabic is the English text", key)
		}
		hasArabic := false
		for _, r := range row[2] {
			hasArabic = hasArabic || unicode.Is(unicode.Arabic, r)
		}
		if !hasArabic {
			t.Errorf("%s: the Arabic text has no Arabic letter", key)
		}
		if regexp.MustCompile(`192\.168\.|0\.0\.0\.0|\.7[89]\b`).MatchString(strings.Join(row[:], " ")) {
			t.Errorf("%s names a lab address", key)
		}
	}
}

func TestLanguageFromTheSessionLocale(t *testing.T) {
	for env, want := range map[string]Lang{
		"LANGUAGE=fr_FR:en":          LangFR,
		"LANG=ar_MA.UTF-8":           LangAR,
		"LC_ALL=fr_CA.UTF-8":         LangFR,
		"LANG=de_DE.UTF-8":           LangEN,
		"LANG=C":                     LangEN,
		"":                           LangEN,
		"LC_MESSAGES=ar_SA.UTF-8":    LangAR,
		"LANGUAGE=en_GB:fr":          LangEN,
		"LC_ALL=C LANG=fr_FR.UTF-8":  LangFR,
		"LANGUAGE= LANG=ar_EG.UTF-8": LangAR,
		"LANGUAGE=arn_CL LANG=fr_FR": LangEN,
	} {
		m := map[string]string{}
		for _, kv := range strings.Fields(env) {
			k, v, _ := strings.Cut(kv, "=")
			m[k] = v
		}
		if got := LangFromEnv(func(k string) string { return m[k] }); got != want {
			t.Errorf("%q -> %s, want %s", env, got, want)
		}
	}
	if ParseLang("AR") != LangAR || ParseLang("fr-FR") != LangFR || ParseLang("xx") != LangEN {
		t.Error("ParseLang")
	}
}

func TestOnlyArabicIsRightToLeftAndIsolatesItsValues(t *testing.T) {
	if !LangAR.RTL() || LangFR.RTL() || LangEN.RTL() {
		t.Fatal("RTL only for Arabic")
	}
	ar := LangAR.T("enrol.done", "http://203.0.113.9:8010")
	if !strings.Contains(ar, "⁦http://203.0.113.9:8010⁩") {
		t.Errorf("Arabic value not isolated left to right: %q", ar)
	}
	for _, l := range []Lang{LangEN, LangFR} {
		if s := l.T("enrol.done", "http://203.0.113.9:8010"); strings.ContainsAny(s, "⁦⁩‎‏") {
			t.Errorf("%s carries direction marks: %q", l, s)
		}
	}
}
