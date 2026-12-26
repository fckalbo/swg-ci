package tray

import (
	"fmt"
	"html"
	"regexp"
	"strings"
	"testing"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W7 AS-7: the tray's notice and menu line. The notice opens at every sign-in (each tray start
// where the service has a notice for this person) and whenever its version changes; never when
// the record is off, armed with this person unlisted, or expired. Words: reports/w7-as-12-words-draft.md.

func onBlock(version int, lang string, pending bool) *ipc.ActivityHealth {
	return &ipc.ActivityHealth{PCState: "on", NoticePending: pending,
		Notice: &ipc.ActivityNotice{Version: version, Contact: "IT desk, extension 1234", Lang: lang, RetentionDays: 30}}
}

func TestNoticeOpensAtEveryTrayStartAndOnAVersionChange(t *testing.T) {
	// A tray start (sign-in): opens once, not again on the next refresh.
	tr := &noticeTracker{}
	if l := tr.next(onBlock(1, "en", true)); !l.Show || !l.AutoOpen {
		t.Fatalf("first answer after a tray start: %+v", l)
	}
	if l := tr.next(onBlock(1, "en", false)); !l.Show || l.AutoOpen {
		t.Fatalf("a refresh after the ack: %+v", l)
	}
	// The notice changed: opens again.
	if l := tr.next(onBlock(2, "en", true)); !l.AutoOpen {
		t.Fatalf("a new version: %+v", l)
	}
	// The next sign-in is a new tray: it opens again even though this session acked before.
	if l := (&noticeTracker{}).next(onBlock(2, "en", false)); !l.Show || !l.AutoOpen {
		t.Fatalf("a new tray start: %+v", l)
	}
	// The service went away and came back with the same notice, still acknowledged: not opened
	// again in this tray run.
	tr.next(onBlock(2, "en", false))
	tr.next(nil)
	if l := tr.next(onBlock(2, "en", false)); l.AutoOpen {
		t.Fatalf("same notice after a reconnect: %+v", l)
	}
	// The service restarted and lost the ack: it waits for the same version again, so it opens.
	if l := tr.next(onBlock(2, "en", true)); !l.AutoOpen {
		t.Fatalf("the service asks for the ack again: %+v", l)
	}
	// Closed without the button: still pending, not opened again by itself (the menu line opens it).
	if l := tr.next(onBlock(2, "en", true)); l.AutoOpen || !l.Show {
		t.Fatalf("still pending: %+v", l)
	}
	// The notice changes while the old one was never acknowledged: the new version opens.
	if l := tr.next(onBlock(3, "en", true)); !l.AutoOpen {
		t.Fatalf("a new version while the old one was still pending: %+v", l)
	}
}

func TestNoNoticeAndNoLineWhenOffArmedOrExpired(t *testing.T) {
	for name, h := range map[string]*ipc.ActivityHealth{
		"no block (older service, or unknown session)": nil,
		"off":                     {PCState: "off"},
		"armed, person unlisted":  {PCState: "armed"},
		"expired":                 {PCState: "expired"},
		"expired with a notice":   {PCState: "expired", Notice: &ipc.ActivityNotice{Version: 1, Lang: "en", RetentionDays: 30}},
		"on but no notice":        {PCState: "on"},
		"on, notice version zero": {PCState: "on", Notice: &ipc.ActivityNotice{Version: 0, Lang: "en", RetentionDays: 30}},
	} {
		if l := (&noticeTracker{}).next(h); l.Show || l.AutoOpen {
			t.Fatalf("%s: %+v", name, l)
		}
	}
}

// The menu line says plainly that this PC records this person, and carries the ruled menu variant
// The menu line says plainly that this PC records this person: its title, its tooltip, and the
// ruled menu line under it (CTO rulings W7 AS-7 words + Arabic); the notice page keeps the full
// ruled sentence.
func TestMenuLineCarriesTheRuledSentence(t *testing.T) {
	for _, tc := range []struct{ lang, title, hint, line, full string }{
		{"en", "Activity record: on", "Click to read what is recorded.", "Recorded only while this icon is running.",
			"This notice is shown at every sign-in; recording happens only while the Amastan icon is running."},
		{"fr", "Relevé d’activité : activé", "Cliquez pour lire ce qui est relevé.", "Relevé uniquement lorsque cette icône est active.",
			"Cet avis s’affiche à chaque connexion ; l’enregistrement n’a lieu que tant que l’icône Amastan fonctionne."},
		{"ar", "سجل النشاط: مفعّل", "انقر لقراءة ما يُسجَّل.", "لا يُسجَّل شيء إلا أثناء تشغيل هذه الأيقونة.",
			"يظهر هذا الإشعار في كل مرة تدخل فيها إلى حسابك؛ ولا يتم التسجيل إلا أثناء تشغيل أيقونة Amastan."},
	} {
		l := (&noticeTracker{}).next(onBlock(1, tc.lang, true))
		if l.Title != tc.title || l.Hint != tc.hint || l.When != tc.line {
			t.Fatalf("%s: %+v", tc.lang, l)
		}
		page, err := renderNotice(ipc.ActivityNotice{Version: 1, Contact: "Support", Lang: tc.lang, RetentionDays: 30}, true, "/a")
		if err != nil || !strings.Contains(string(page), tc.full) {
			t.Fatalf("%s page lacks the full ruled sentence (%v)", tc.lang, err)
		}
	}
}

var placeholder = regexp.MustCompile(`\{[^}]*\}`)

// Every language has every key, with no empty value and the same placeholders; nothing names a
// country, a law or a vendor. A language not written falls back to English.
func TestTheStringTableIsWhole(t *testing.T) {
	en, _ := trayWords("en")
	if len(en) != 24 {
		t.Fatalf("en has %d keys, want 24", len(en))
	}
	for _, lang := range []string{"en", "fr", "ar"} {
		w, htmlLang := trayWords(lang)
		if htmlLang != lang {
			t.Fatalf("%s: words in %q", lang, htmlLang)
		}
		if len(w) != len(en) {
			t.Fatalf("%s has %d keys, en %d", lang, len(w), len(en))
		}
		for k := range en {
			if strings.TrimSpace(w[k]) == "" {
				t.Fatalf("%s: key %s is empty", lang, k)
			}
			if got, want := strings.Join(placeholder.FindAllString(w[k], -1), " "), strings.Join(placeholder.FindAllString(en[k], -1), " "); got != want {
				t.Fatalf("%s %s: placeholders %q, en %q", lang, k, got, want)
			}
		}
		for k, v := range w {
			for _, bad := range []string{"OneDrive", "Dropbox", "Google", "GDPR", "RGPD", "Morocco", "Maroc", "prevent", "empêche"} {
				if strings.Contains(v, bad) {
					t.Fatalf("%s %s names %q", lang, k, bad)
				}
			}
		}
	}
	if w, wordsLang := trayWords("de"); wordsLang != "en" || w["tray.activity.menu"] != en["tray.activity.menu"] {
		t.Fatalf("an unwritten language falls back to English, got %q", wordsLang)
	}
	// The ruled words (CTO rulings W7 AS-5/AS-7 point 4, and W7 AS-7 words + Arabic).
	fr, _ := trayWords("fr")
	ar, _ := trayWords("ar")
	for k, want := range map[string][3]string{
		"tray.activity.notice.ack":   {"I have read this notice", "J’ai lu cet avis", "قرأتُ هذا الإشعار"},
		"tray.activity.notice.close": {"Close", "Fermer", "إغلاق"},
		"tray.activity.menuLine":     {"Recorded only while this icon is running.", "Relevé uniquement lorsque cette icône est active.", "لا يُسجَّل شيء إلا أثناء تشغيل هذه الأيقونة."},
		"tray.activity.menuHint":     {"Click to read what is recorded.", "Cliquez pour lire ce qui est relevé.", "انقر لقراءة ما يُسجَّل."},
	} {
		if en[k] != want[0] || fr[k] != want[1] || ar[k] != want[2] {
			t.Fatalf("%s: en %q fr %q ar %q, want %q", k, en[k], fr[k], ar[k], want)
		}
	}
	for lang, end := range map[string]string{
		"en": "its contents stay on the PC; its name and folder are kept with the flag.",
		"fr": "son contenu reste sur le PC ; son nom et son dossier sont conservés avec le signalement.",
		"ar": "ويبقى محتواه على الحاسوب، ويُحفظ اسمه ومجلده مع العلامة.",
	} {
		if w, _ := trayWords(lang); !strings.HasSuffix(w["tray.activity.notice.never"], end) {
			t.Fatalf("%s never line does not end with the name clause", lang)
		}
	}
	if !strings.Contains(ar["tray.activity.notice.who"], "وحدة تحكم Amastan") || strings.Contains(ar["tray.activity.notice.who"], "لوحة تحكم") {
		t.Fatal("ar: the console is not named as in the console")
	}
}

// Arabic counts the days by N: 3 to 10 take the plural, 11 and above the singular accusative;
// never the screen shorthand.
func TestArabicDaysFollowN(t *testing.T) {
	for _, tc := range []struct {
		n    int
		want string
	}{
		{7, "<bdi>7</bdi> أيام، ثم يُحذف."}, {10, "<bdi>10</bdi> أيام، ثم يُحذف."}, {11, "<bdi>11</bdi> يومًا، ثم يُحذف."}, {90, "<bdi>90</bdi> يومًا، ثم يُحذف."},
	} {
		page, err := renderNotice(ipc.ActivityNotice{Version: 1, Contact: "IT desk, ext. 1234", Lang: "ar", RetentionDays: tc.n}, true, "/a")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(page), tc.want) || strings.Contains(string(page), "</bdi> يوم،") {
			t.Fatalf("N=%d: page lacks %q", tc.n, tc.want)
		}
	}
	for _, n := range []int{7, 30} {
		for _, lang := range []string{"en", "fr"} {
			page, _ := renderNotice(ipc.ActivityNotice{Version: 1, Contact: "x", Lang: lang, RetentionDays: n}, true, "/a")
			if strings.Contains(string(page), "أيام") || strings.Contains(string(page), "يومًا") {
				t.Fatalf("%s N=%d carries an Arabic day word", lang, n)
			}
		}
	}
}

// The retention sentence carries a day word only for the ruled range 7 to 90 (CTO ruling on the
// AS-7 round-2 open points). Any other value, in every language, shows the digit-only form, a
// label and the number, so no day-word agreement is guessed. The rest of the "Kept" fact stays.
func TestRetentionDayWordOnlyInsideTheRuledRange(t *testing.T) {
	digitOnly := map[string]string{
		"en": "Number of days before deletion: <bdi>%d</bdi>.",
		"fr": "Nombre de jours avant suppression : <bdi>%d</bdi>.",
		"ar": "عدد الأيام قبل الحذف: <bdi>%d</bdi>.",
	}
	dayWord := map[string]map[int]string{
		"en": {7: "<bdi>7</bdi> days, then deleted.", 90: "<bdi>90</bdi> days, then deleted."},
		"fr": {7: "<bdi>7</bdi> jours, puis supprimé.", 90: "<bdi>90</bdi> jours, puis supprimé."},
		"ar": {7: "<bdi>7</bdi> أيام، ثم يُحذف.", 90: "<bdi>90</bdi> يومًا، ثم يُحذف."},
	}
	rest := map[string]string{
		"en": "Rows added to an investigation case are kept with the case.",
		"fr": "Les lignes ajoutées à un dossier d’enquête sont gardées avec le dossier.",
		"ar": "الإدخالات التي تُضاف إلى ملف التحقيق تُحفظ مع ملف التحقيق.",
	}
	for _, lang := range []string{"en", "fr", "ar"} {
		for _, n := range []int{0, 1, 2, 6, 7, 90, 91, 100} {
			page, err := renderNotice(ipc.ActivityNotice{Version: 1, Contact: "x", Lang: lang, RetentionDays: n}, true, "/a")
			if err != nil {
				t.Fatal(err)
			}
			s := string(page)
			if !strings.Contains(s, rest[lang]) {
				t.Fatalf("%s N=%d: the rest of the Kept fact is gone", lang, n)
			}
			digits := strings.Contains(s, fmt.Sprintf(digitOnly[lang], n))
			if want, inRange := dayWord[lang][n]; inRange {
				if !strings.Contains(s, want) || digits {
					t.Fatalf("%s N=%d: want the day-word form %q", lang, n, want)
				}
				continue
			}
			if !digits {
				t.Fatalf("%s N=%d: no digit-only form", lang, n)
			}
			for _, word := range []string{"</bdi> days", "</bdi> jours", "</bdi> أيام", "</bdi> يومًا", "</bdi> يوم"} {
				if strings.Contains(s, word) {
					t.Fatalf("%s N=%d: a day word agrees with N (%q)", lang, n, word)
				}
			}
		}
	}
}

// The button says it records the reading only when it sends the ack: pending -> "I have read this
// notice"; reopened from the menu with nothing pending -> "Close".
func TestTheButtonTextDependsOnPending(t *testing.T) {
	for _, tc := range []struct {
		lang      string
		pending   bool
		want, not string
	}{
		{"en", true, "I have read this notice", "Close"},
		{"en", false, "Close", "I have read this notice"},
		{"fr", true, "J’ai lu cet avis", "Fermer"},
		{"fr", false, "Fermer", "J’ai lu cet avis"},
		{"ar", true, "قرأتُ هذا الإشعار", "إغلاق"},
		{"ar", false, "إغلاق", "قرأتُ هذا الإشعار"},
	} {
		page, err := renderNotice(ipc.ActivityNotice{Version: 2, Contact: "Support", Lang: tc.lang, RetentionDays: 30}, tc.pending, "/a")
		if err != nil {
			t.Fatal(err)
		}
		s := string(page)
		if !strings.Contains(s, html.EscapeString(tc.want)+"</button>") || strings.Contains(s, html.EscapeString(tc.not)) {
			t.Fatalf("%s pending=%v: button is not %q", tc.lang, tc.pending, tc.want)
		}
	}
}

// The button sends the ack only for the notice the service says is pending, in that version.
func TestTheButtonAcksOnlyThePendingVersion(t *testing.T) {
	for _, tc := range []struct {
		name        string
		h           *ipc.ActivityHealth
		version     int
		send, stale bool
	}{
		{"pending, same version", onBlock(3, "en", true), 3, true, false},
		{"already acked in this session: only closes", onBlock(3, "en", false), 3, false, false},
		{"the page shows an older notice", onBlock(4, "en", true), 3, false, true},
		{"the record went off", &ipc.ActivityHealth{PCState: "off"}, 3, false, true},
		{"no block", nil, 3, false, true},
		{"expired", &ipc.ActivityHealth{PCState: "expired"}, 3, false, true},
	} {
		send, stale := ackFor(tc.h, tc.version)
		if send != tc.send || stale != tc.stale {
			t.Fatalf("%s: send=%v stale=%v", tc.name, send, stale)
		}
	}
}

func TestTheNoticePageCarriesEveryFactAndEscapes(t *testing.T) {
	n := ipc.ActivityNotice{Version: 7, Contact: `IT desk <script>alert(1)</script> & co`, Lang: "en", RetentionDays: 45}
	page, err := renderNotice(n, true, "/notice/k/ack")
	if err != nil {
		t.Fatal(err)
	}
	s := string(page)
	for _, want := range []string{
		`<html lang="en" dir="ltr">`, "Activity record is on",
		"This notice is shown at every sign-in; recording happens only while the Amastan icon is running.",
		"Recorded:", "Never recorded:", "what you type, your screen, your clipboard, window titles",
		"Who can see it:", "Kept:", "<bdi>45</bdi> days, then deleted.", "This record does not block anything.",
		"Questions:", "<bdi>IT desk &lt;script&gt;alert(1)&lt;/script&gt; &amp; co</bdi>", `data-ack="/notice/k/ack"`, `data-version="7"`,
		"Also shown with it:", "I have read this notice",
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("page lacks %q", want)
		}
	}
	// Every placeholder is isolated in <bdi>, whatever the language: no bare value is left.
	if strings.Count(s, "<bdi>") != strings.Count(s, "</bdi>") || strings.Count(s, "<bdi>45</bdi>") < 1 ||
		strings.Contains(s, " 45 days") || strings.Contains(s, "> IT desk") {
		t.Fatal("a placeholder is not wrapped in <bdi>")
	}
	for _, bad := range []string{"<script>alert(1)", "{N}", "{contact}", "&lt;bdi&gt;"} {
		if strings.Contains(s, bad) {
			t.Fatalf("page carries %q", bad)
		}
	}
	fr, err := renderNotice(ipc.ActivityNotice{Version: 1, Contact: "Support", Lang: "fr", RetentionDays: 30}, true, "/a")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`<html lang="fr" dir="ltr">`, "Le relevé d’activité est activé", "<bdi>30</bdi> jours, puis supprimé.", "Ce relevé ne bloque rien.", "<bdi>Support</bdi>"} {
		if !strings.Contains(string(fr), want) {
			t.Fatalf("fr page lacks %q", want)
		}
	}
	// RTL (W7 lead): an ar page has its root in Arabic, right to left, and the placeholders isolated;
	// the Arabic questions line has no full stop after the contact (words draft §9).
	ar, _ := renderNotice(ipc.ActivityNotice{Version: 1, Contact: "Support", Lang: "ar", RetentionDays: 30}, true, "/a")
	for _, want := range []string{`<html lang="ar" dir="rtl">`, "سجل النشاط مفعّل", "<bdi>30</bdi> يومًا، ثم يُحذف.", "<bdi>Support</bdi></p>"} {
		if !strings.Contains(string(ar), want) {
			t.Fatalf("ar page lacks %q", want)
		}
	}
}
