//go:build linux

package session

import (
	"fmt"
	"strings"
)

// Lang is a language of the helper's windows and notifications: en, fr or ar (Arabic, right to
// left). The words follow the Windows setup wizard's (W7-SETUP strings: appliance, check code,
// enrolment code, console, Computers › Add computers).
type Lang string

const (
	LangEN Lang = "en"
	LangFR Lang = "fr"
	LangAR Lang = "ar"
)

// Unicode isolates: in Arabic every value put into a sentence (an address, a URL, a check code, a
// number, a command) is wrapped LEFT-TO-RIGHT ISOLATE ... POP DIRECTIONAL ISOLATE, so it stays
// left to right inside right-to-left text.
const (
	lri = "⁦"
	pdi = "⁩"
)

// RTL: Arabic is written right to left.
func (l Lang) RTL() bool { return l == LangAR }

// ParseLang maps a locale or a --lang value (fr_FR.UTF-8, ar-MA, en) to en, fr or ar; anything
// else is English.
func ParseLang(s string) Lang {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.IndexAny(s, "_-.@:"); i >= 0 {
		s = s[:i]
	}
	switch s {
	case "fr":
		return LangFR
	case "ar":
		return LangAR
	}
	return LangEN
}

// LangFromEnv picks the language the way gettext does: LANGUAGE (first entry), then LC_ALL,
// LC_MESSAGES, LANG.
func LangFromEnv(getenv func(string) string) Lang {
	for _, k := range []string{"LANGUAGE", "LC_ALL", "LC_MESSAGES", "LANG"} {
		v := strings.TrimSpace(getenv(k))
		if v == "" || v == "C" || v == "POSIX" {
			continue
		}
		return ParseLang(strings.Split(v, ":")[0])
	}
	return LangEN
}

// T is the text of key in l, with args put in (isolated left to right in Arabic).
func (l Lang) T(key string, args ...any) string {
	row, ok := texts[key]
	if !ok {
		return key
	}
	f := row[0]
	switch l {
	case LangFR:
		f = row[1]
	case LangAR:
		f = row[2]
	}
	if len(args) == 0 {
		return f
	}
	if l.RTL() {
		iso := make([]any, len(args))
		for i, a := range args {
			iso[i] = lri + fmt.Sprint(a) + pdi
		}
		args = iso
	}
	return fmt.Sprintf(f, args...)
}

// texts: key -> {English, French, Arabic}. %s marks a value (address, URL, code, command, word).
var texts = map[string][3]string{
	"app.name": {"Amastan Agent", "Agent Amastan", "وكيل Amastan"},

	"btn.submit": {"Submit", "Envoyer", "إرسال"},
	"btn.deny":   {"Deny", "Refuser", "رفض"},
	"btn.close":  {"Close", "Fermer", "إغلاق"},
	"btn.enrol":  {"Enrol", "Inscrire", "تسجيل"},
	"btn.cancel": {"Cancel", "Annuler", "إلغاء"},

	"justify.title": {"Business justification", "Justification métier", "مبرّر العمل"},
	"justify.body": {
		"A sensitive transfer needs a business reason. This is recorded as your justification, not an automatic quote.\n\n%s",
		"Un transfert sensible nécessite une raison professionnelle. Elle est enregistrée comme votre justification, pas comme une citation automatique.\n\n%s",
		"يحتاج نقل حساس إلى سبب يتعلق بالعمل. يُسجَّل ما تكتبه كمبرّر منك، وليس كنص تلقائي.\n\n%s",
	},
	"justify.empty": {"Enter a justification, or deny.", "Saisissez une justification, ou refusez.", "اكتب مبرّرًا، أو اختر الرفض."},
	"justify.noDialog": {
		"A sensitive transfer needs a business reason, but this PC cannot show the justification form (%s is not installed). No justification was recorded for it.",
		"Un transfert sensible nécessite une raison professionnelle, mais ce PC ne peut pas afficher le formulaire de justification (%s n’est pas installé). Aucune justification n’a été enregistrée.",
		"يحتاج نقل حساس إلى سبب يتعلق بالعمل، لكن هذا الحاسوب لا يستطيع عرض نموذج المبرّر (لم يُثبَّت %s). لم يُسجَّل أي مبرّر.",
	},

	"status.title":      {"Amastan Agent status", "État de l’agent Amastan", "حالة وكيل Amastan"},
	"status.serviceOK":  {"Service: running (%s)", "Service : en marche (%s)", "الخدمة: تعمل (%s)"},
	"status.serviceOff": {"Service: not reachable (%s)", "Service : injoignable (%s)", "الخدمة: لا يمكن الوصول إليها (%s)"},
	"status.enrolled":   {"Enrolled: yes, device %s", "Inscrit : oui, appareil %s", "مسجَّل: نعم، الجهاز %s"},
	"status.notEnrolled": {
		"Enrolled: no. Open “Enrol this PC” in the Amastan Agent menu.",
		"Inscrit : non. Ouvrez « Inscrire ce PC » dans le menu de l’agent Amastan.",
		"مسجَّل: لا. افتح «تسجيل هذا الحاسوب» من قائمة وكيل Amastan.",
	},
	"status.appliance": {"Appliance: %s", "Appliance : %s", "جهاز Amastan: %s"},
	"status.proxy":     {"Web traffic through the appliance: %s", "Trafic web via l’appliance : %s", "حركة الويب عبر جهاز Amastan: %s"},
	"status.ca":        {"Appliance certificate trusted: %s", "Certificat de l’appliance approuvé : %s", "شهادة جهاز Amastan موثوقة: %s"},
	"status.dns":       {"DNS settings as asked: %s", "Réglages DNS demandés : %s", "إعدادات DNS المطلوبة: %s"},
	"status.browser":   {"Browser policies in place: %s", "Stratégies des navigateurs en place : %s", "سياسات المتصفحات مطبّقة: %s"},
	"status.heartbeat": {"Last contact with the appliance: %s", "Dernier contact avec l’appliance : %s", "آخر اتصال بجهاز Amastan: %s"},
	"status.yes":       {"yes", "oui", "نعم"},
	"status.no":        {"no", "non", "لا"},
	"status.never":     {"never", "jamais", "أبدًا"},
	"status.session":   {"Desktop session: %s", "Session de bureau : %s", "جلسة سطح المكتب: %s"},
	"status.noSession": {
		"Desktop session: none found (no display)",
		"Session de bureau : aucune trouvée (pas d’affichage)",
		"جلسة سطح المكتب: لم يُعثر على أي جلسة (لا توجد شاشة)",
	},
	"status.trayNoHost": {
		"No tray icon: this desktop has no StatusNotifierItem/AppIndicator area. The status shows in this window and in notifications.",
		"Pas d’icône dans la barre d’état : ce bureau n’a pas de zone StatusNotifierItem/AppIndicator. L’état s’affiche dans cette fenêtre et dans les notifications.",
		"لا توجد أيقونة في شريط النظام: لا يحتوي سطح المكتب هذا على منطقة StatusNotifierItem/AppIndicator. تظهر الحالة في هذه النافذة وفي الإشعارات.",
	},
	"status.trayNotBuilt": {
		"No tray icon: this desktop could show one, but this agent version has no tray icon yet. The status shows in this window and in notifications.",
		"Pas d’icône dans la barre d’état : ce bureau pourrait en afficher une, mais cette version de l’agent n’en a pas encore. L’état s’affiche dans cette fenêtre et dans les notifications.",
		"لا توجد أيقونة في شريط النظام: يستطيع سطح المكتب هذا عرضها، لكن هذا الإصدار من الوكيل لا يتضمنها بعد. تظهر الحالة في هذه النافذة وفي الإشعارات.",
	},
	"status.limits": {"Not available in this session: %s", "Indisponible dans cette session : %s", "غير متاح في هذه الجلسة: %s"},

	"notify.changed": {
		"Status: %s. Open Amastan Agent in the applications menu for details.",
		"État : %s. Ouvrez Agent Amastan dans le menu des applications pour le détail.",
		"الحالة: %s. افتح وكيل Amastan من قائمة التطبيقات لمعرفة التفاصيل.",
	},
	"notify.notEnrolled": {
		"This PC is not enrolled on an Amastan appliance yet.",
		"Ce PC n’est pas encore inscrit sur une appliance Amastan.",
		"هذا الحاسوب غير مسجَّل بعد في جهاز Amastan.",
	},
	"notify.serviceDown": {
		"The Amastan Agent service is not reachable on this PC.",
		"Le service de l’agent Amastan est injoignable sur ce PC.",
		"لا يمكن الوصول إلى خدمة وكيل Amastan على هذا الحاسوب.",
	},

	"enrol.title": {"Enrol this PC", "Inscrire ce PC", "تسجيل هذا الحاسوب"},
	"enrol.body": {
		"This PC will be enrolled on the Amastan appliance at %s.\n\nCheck code: %s\nCompare it with the check code in the console (Computers › Add computers). If they differ, click Cancel.\n\nType the enrolment code from the console. The code is used once and is not saved on this PC. An administrator password is asked next.",
		"Ce PC va être inscrit sur l’appliance Amastan %s.\n\nCode de vérification : %s\nComparez-le avec le code de vérification affiché dans la console (Ordinateurs › Ajouter des ordinateurs). S’ils diffèrent, cliquez sur Annuler.\n\nSaisissez le code d’inscription affiché dans la console. Le code ne sert qu’une fois et n’est pas enregistré sur ce PC. Un mot de passe d’administrateur est ensuite demandé.",
		"سيُسجَّل هذا الحاسوب في جهاز Amastan على العنوان %s.\n\nرمز التحقق: %s\nقارنه برمز التحقق الظاهر في وحدة التحكم (أجهزة الكمبيوتر › إضافة أجهزة). إذا اختلفا، انقر إلغاء.\n\nاكتب رمز التسجيل الظاهر في وحدة التحكم. يُستخدم الرمز مرة واحدة ولا يُحفَظ على هذا الحاسوب. ستُطلب بعد ذلك كلمة مرور المسؤول.",
	},
	"enrol.empty": {"Type the enrolment code, or click Cancel.", "Saisissez le code d’inscription, ou cliquez sur Annuler.", "اكتب رمز التسجيل، أو انقر إلغاء."},
	"enrol.retry": {
		"The last try did not work. Check the enrolment code in the console, then type it again.",
		"Le dernier essai n’a pas abouti. Vérifiez le code d’inscription dans la console, puis saisissez-le de nouveau.",
		"لم تنجح المحاولة الأخيرة. تحقّق من رمز التسجيل في وحدة التحكم، ثم اكتبه مرة أخرى.",
	},
	"enrol.done": {
		"This PC is enrolled on the appliance at %s.",
		"Ce PC est inscrit sur l’appliance %s.",
		"هذا الحاسوب مسجَّل في جهاز Amastan على العنوان %s.",
	},
	"enrol.failed": {
		"Enrolment did not work:\n%s",
		"L’inscription n’a pas abouti :\n%s",
		"لم ينجح التسجيل:\n%s",
	},
	"enrol.notAuthorized": {
		"Enrolment needs an administrator password. Nothing was changed.",
		"L’inscription nécessite un mot de passe d’administrateur. Rien n’a été modifié.",
		"يحتاج التسجيل إلى كلمة مرور المسؤول. لم يُغيَّر شيء.",
	},
	"enrol.noBundle": {
		"This package was not made for a particular appliance, so this window cannot check the appliance. Ask your IT team for the package from your appliance's console, or enrol in a terminal:\n%s",
		"Ce paquet n’a pas été préparé pour une appliance précise : cette fenêtre ne peut donc pas vérifier l’appliance. Demandez à votre équipe informatique le paquet issu de la console de votre appliance, ou inscrivez ce PC dans un terminal :\n%s",
		"لم تُعَدّ هذه الحزمة لجهاز Amastan محدد، لذلك لا تستطيع هذه النافذة التحقق منه. اطلب من فريق تقنية المعلومات الحزمة من وحدة التحكم في جهازك، أو سجّل هذا الحاسوب من الطرفية:\n%s",
	},
	"enrol.badBundle": {
		"The appliance files in this package cannot be used: %s\nDownload the package again from the console.",
		"Les fichiers de l’appliance de ce paquet sont inutilisables : %s\nTéléchargez de nouveau le paquet depuis la console.",
		"لا يمكن استخدام ملفات جهاز Amastan في هذه الحزمة: %s\nنزّل الحزمة مرة أخرى من وحدة التحكم.",
	},
	"enrol.noPkexec": {
		"This window cannot ask for an administrator password (%s is missing). Enrol in a terminal:\n%s",
		"Cette fenêtre ne peut pas demander de mot de passe d’administrateur (%s est absent). Inscrivez ce PC dans un terminal :\n%s",
		"لا تستطيع هذه النافذة طلب كلمة مرور المسؤول (%s غير موجود). سجّل هذا الحاسوب من الطرفية:\n%s",
	},
	"enrol.noWindow": {
		"The enrolment window needs a desktop session with %s. Enrol in a terminal:\n%s",
		"La fenêtre d’inscription a besoin d’une session de bureau avec %s. Inscrivez ce PC dans un terminal :\n%s",
		"تحتاج نافذة التسجيل إلى جلسة سطح مكتب فيها %s. سجّل هذا الحاسوب من الطرفية:\n%s",
	},
}
