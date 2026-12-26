package tray

// W7 AS-7: the employee-facing words of the activity record in the tray, EN, FR and AR. EN and FR
// are reports/w7-as-12-words-draft.md §2.1 (menu line) and §2.2 (the notice); AR is its §9 column.
// The final words are the CTO's rulings (W7 AS-5/AS-7 questions, point 4; W7 AS-7 words + Arabic,
// 2026-12-25T01:56Z): tray.activity.menuLine is the menu sentence and menuHint its tooltip;
// tray.activity.notice.when is the full ruled sentence on the notice page; notice.ack is the
// button that sends the ack and notice.close the button when nothing is pending; the "never" line
// ends with the name-and-folder clause; the Arabic console is «وحدة تحكم Amastan». The notice is
// split into its paragraphs. Any language other than en, fr and ar falls back to English.
// {N} is the retention in days, {contact} the notice contact (both from the appliance). The "Kept"
// fact is notice.kept (with the day word; for 7 to 90 days only, the Arabic word following N:
// arabicDays in notice_page.go) or, for any other N, notice.keptDigits (a label and the number, no
// agreement guessed), then notice.keptCase. The French ack uses ’ like the rest of the French.
var trayStrings = map[string]map[string]string{
	"en": {
		"tray.activity.menu":                  "Activity record: on",
		"tray.activity.menuHint":              "Click to read what is recorded.",
		"tray.activity.menuLine":              "Recorded only while this icon is running.",
		"tray.activity.notice.title":          "Activity record is on",
		"tray.activity.notice.intro":          "Your company has turned on the Amastan activity record for your account on this PC.",
		"tray.activity.notice.when":           "This notice is shown at every sign-in; recording happens only while the Amastan icon is running.",
		"tray.activity.notice.again":          "It is shown again whenever it changes.",
		"tray.activity.notice.recordedLabel":  "Recorded:",
		"tray.activity.notice.recorded":       "the programs you start (name, folder, publisher, whether it is signed, a fingerprint of the program file) with the time. Files you copy to a USB drive or save in a cloud sync folder (name, folder, size, fingerprint, the drive or folder) with the time.",
		"tray.activity.notice.alsoLabel":      "Also shown with it:",
		"tray.activity.notice.also":           "files your company's data rules flag. Those flags are recorded for every company PC, not by this activity record.",
		"tray.activity.notice.neverLabel":     "Never recorded:",
		"tray.activity.notice.never":          "what you type, your screen, your clipboard, window titles, files you only open, and the contents of your files. Data rules may check a file on this PC to flag it; its contents stay on the PC; its name and folder are kept with the flag.",
		"tray.activity.notice.whoLabel":       "Who can see it:",
		"tray.activity.notice.who":            "people your company gives this right in the Amastan console. They must type a reason, and each look is logged.",
		"tray.activity.notice.keptLabel":      "Kept:",
		"tray.activity.notice.kept":           "{N} days, then deleted.",
		"tray.activity.notice.keptDigits":     "Number of days before deletion: {N}.",
		"tray.activity.notice.keptCase":       "Rows added to an investigation case are kept with the case. Turning this record off deletes its own rows only; flagged files follow your company's data-rule settings.",
		"tray.activity.notice.noBlock":        "This record does not block anything.",
		"tray.activity.notice.questionsLabel": "Questions:",
		"tray.activity.notice.questions":      "{contact}.",
		"tray.activity.notice.ack":            "I have read this notice",
		"tray.activity.notice.close":          "Close",
	},
	"fr": {
		"tray.activity.menu":                  "Relevé d’activité : activé",
		"tray.activity.menuHint":              "Cliquez pour lire ce qui est relevé.",
		"tray.activity.menuLine":              "Relevé uniquement lorsque cette icône est active.",
		"tray.activity.notice.title":          "Le relevé d’activité est activé",
		"tray.activity.notice.intro":          "Votre entreprise a activé le relevé d’activité Amastan pour votre compte sur ce PC.",
		"tray.activity.notice.when":           "Cet avis s’affiche à chaque connexion ; l’enregistrement n’a lieu que tant que l’icône Amastan fonctionne.",
		"tray.activity.notice.again":          "Il s’affiche à nouveau à chaque changement.",
		"tray.activity.notice.recordedLabel":  "Relevé :",
		"tray.activity.notice.recorded":       "les programmes que vous lancez (nom, dossier, éditeur, signé ou non, empreinte du fichier du programme) avec l’heure. Les fichiers que vous copiez sur une clé USB ou enregistrez dans un dossier synchronisé (nom, dossier, taille, empreinte, la clé ou le dossier) avec l’heure.",
		"tray.activity.notice.alsoLabel":      "Aussi affiché avec :",
		"tray.activity.notice.also":           "les fichiers signalés par les règles de données de votre entreprise. Ces signalements sont relevés pour chaque PC de l’entreprise, pas par ce relevé d’activité.",
		"tray.activity.notice.neverLabel":     "Jamais relevé :",
		"tray.activity.notice.never":          "ce que vous tapez, votre écran, votre presse-papiers, les titres de fenêtres, les fichiers que vous ouvrez seulement, et le contenu de vos fichiers. Les règles de données peuvent vérifier un fichier sur ce PC pour le signaler ; son contenu reste sur le PC ; son nom et son dossier sont conservés avec le signalement.",
		"tray.activity.notice.whoLabel":       "Qui peut le voir :",
		"tray.activity.notice.who":            "les personnes à qui votre entreprise donne ce droit dans la console Amastan. Elles doivent saisir un motif, et chaque consultation est enregistrée.",
		"tray.activity.notice.keptLabel":      "Conservé :",
		"tray.activity.notice.kept":           "{N} jours, puis supprimé.",
		"tray.activity.notice.keptDigits":     "Nombre de jours avant suppression : {N}.",
		"tray.activity.notice.keptCase":       "Les lignes ajoutées à un dossier d’enquête sont gardées avec le dossier. Désactiver ce relevé supprime seulement ses propres lignes ; les fichiers signalés suivent les réglages des règles de données de votre entreprise.",
		"tray.activity.notice.noBlock":        "Ce relevé ne bloque rien.",
		"tray.activity.notice.questionsLabel": "Questions :",
		"tray.activity.notice.questions":      "{contact}.",
		"tray.activity.notice.ack":            "J’ai lu cet avis",
		"tray.activity.notice.close":          "Fermer",
	},
	"ar": {
		"tray.activity.menu":                  "سجل النشاط: مفعّل",
		"tray.activity.menuHint":              "انقر لقراءة ما يُسجَّل.",
		"tray.activity.menuLine":              "لا يُسجَّل شيء إلا أثناء تشغيل هذه الأيقونة.",
		"tray.activity.notice.title":          "سجل النشاط مفعّل",
		"tray.activity.notice.intro":          "فعّلت شركتك سجل نشاط Amastan لحسابك على هذا الحاسوب.",
		"tray.activity.notice.when":           "يظهر هذا الإشعار في كل مرة تدخل فيها إلى حسابك؛ ولا يتم التسجيل إلا أثناء تشغيل أيقونة Amastan.",
		"tray.activity.notice.again":          "ويظهر من جديد كلما تغيّر.",
		"tray.activity.notice.recordedLabel":  "ما يُسجَّل:",
		"tray.activity.notice.recorded":       "البرامج التي تشغّلها (الاسم، والمجلد، والجهة الناشرة، وهل البرنامج موقَّع رقميًا، وبصمة ملف البرنامج) مع الوقت. والملفات التي تنسخها إلى ذاكرة USB أو تحفظها في مجلد مزامنة سحابية (الاسم، والمجلد، والحجم، والبصمة، والذاكرة أو المجلد) مع الوقت.",
		"tray.activity.notice.alsoLabel":      "يظهر معه أيضًا:",
		"tray.activity.notice.also":           "الملفات التي تُعلِّم عليها قواعد حماية البيانات في شركتك. هذه العلامات تُسجَّل لكل حاسوب في الشركة، وليس عن طريق سجل النشاط هذا.",
		"tray.activity.notice.neverLabel":     "لا يُسجَّل أبدًا:",
		"tray.activity.notice.never":          "ما تكتبه، وشاشتك، والحافظة، وعناوين النوافذ، والملفات التي تفتحها فقط، ومحتوى ملفاتك. قد تفحص قواعد حماية البيانات ملفًا على هذا الحاسوب لتُعلِّم عليه؛ ويبقى محتواه على الحاسوب، ويُحفظ اسمه ومجلده مع العلامة.",
		"tray.activity.notice.whoLabel":       "من يمكنه الاطلاع عليه:",
		"tray.activity.notice.who":            "الأشخاص الذين تمنحهم شركتك هذا الحق في وحدة تحكم Amastan. ويجب عليهم كتابة سبب، وكل اطلاع يُسجَّل.",
		"tray.activity.notice.keptLabel":      "مدة الحفظ:",
		"tray.activity.notice.kept":           "{N} يومًا، ثم يُحذف.",
		"tray.activity.notice.keptDigits":     "عدد الأيام قبل الحذف: {N}.",
		"tray.activity.notice.keptCase":       "الإدخالات التي تُضاف إلى ملف التحقيق تُحفظ مع ملف التحقيق. وإيقاف هذا السجل يحذف إدخالاته هو فقط؛ أما الملفات المعلَّم عليها فتتبع إعدادات قواعد حماية البيانات في شركتك.",
		"tray.activity.notice.noBlock":        "هذا السجل لا يحجب أي شيء.",
		"tray.activity.notice.questionsLabel": "للاستفسار:",
		"tray.activity.notice.questions":      "{contact}",
		"tray.activity.notice.ack":            "قرأتُ هذا الإشعار",
		"tray.activity.notice.close":          "إغلاق",
	},
}

// trayWords returns the strings for a notice language and the language they are in. Only en, fr
// and ar are written; every other language gets English.
func trayWords(lang string) (map[string]string, string) {
	if w, ok := trayStrings[lang]; ok {
		return w, lang
	}
	return trayStrings["en"], "en"
}
