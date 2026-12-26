package tray

import (
	"bytes"
	"html/template"
	"strconv"
	"strings"

	"github.com/Kabdi-Kalboddine/swg-project/pilot-connector/internal/ipc"
)

// W7 AS-7: the employee notice page (design §4.2, words draft §2.2), served on the tray's
// loopback address like the justify page, in the dashboard's style. Its one button posts the
// notice version to ackPath; the tray then sends activity.notice.ack over the pipe. An ar page is
// right to left (lang="ar" dir="rtl"), and every value put in a placeholder is isolated in <bdi>
// in every language, so a Latin contact or a number does not move the punctuation around it.

var noticePage = template.Must(template.New("notice").Parse(`<!DOCTYPE html>
<html lang="{{.Lang}}" dir="{{.Dir}}">
<head>
<meta charset="utf-8"/>
<title>{{.Title}}</title>
<style>
  * { box-sizing: border-box; margin: 0; padding: 0; }
  body { font-family: "Segoe UI", Tahoma, sans-serif; background: #e8eef5; color: #1a2a3a; word-spacing: 0.04em; }
  .header { background: linear-gradient(135deg, #0a0f2c 0%, #1a3a5c 50%, #0d2847 100%); color: #fff; padding: 14px 24px; display: flex; align-items: center; gap: 14px; }
  .header img { width: 44px; height: 44px; border-radius: 8px; object-fit: contain; }
  .header .brand { font-size: 13px; opacity: 0.9; color: #6ee7d8; }
  .header h1 { font-size: 20px; font-weight: 600; }
  .main { padding: 24px; max-width: 760px; margin: 0 auto; }
  .card { background: #fff; border: 1px solid #c5d4e8; border-radius: 8px; padding: 16px 24px; }
  .card p { font-size: 14px; line-height: 1.5; margin-bottom: 10px; }
  .card button { border: 1px solid #4a90c9; background: #357abd; color: #fff; border-radius: 6px; padding: 6px 18px; cursor: pointer; font: inherit; margin-top: 6px; }
  .card button:disabled { opacity: 0.5; cursor: default; }
</style>
</head>
<body>
<div class="header">
  <img src="/amastan-mark.png" alt="Amastan" />
  <div>
    <div class="brand">Amastan Endpoint Agent</div>
    <h1>{{.Title}}</h1>
  </div>
</div>
<div class="main">
  <div class="card">
    <p>{{.Intro}} {{.When}} {{.Again}}</p>
{{range .Facts}}    <p><strong>{{.Label}}</strong> {{.Text}}</p>
{{end}}    <p>{{.NoBlock}}</p>
    <p><strong>{{.QuestionsLabel}}</strong> {{.Questions}}</p>
    <button id="close" type="button" data-ack="{{.AckPath}}" data-version="{{.Version}}">{{.Button}}</button>
  </div>
</div>
<script>
document.getElementById('close').addEventListener('click', function () {
  var b = this;
  b.disabled = true;
  fetch(b.dataset.ack, { method: 'POST', headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ version: Number(b.dataset.version) }) })
    .then(function (r) {
      if (r.status === 409) { location.reload(); return; }
      if (!r.ok) { b.disabled = false; return; }
      window.close();
    })
    .catch(function () { b.disabled = false; });
});
</script>
</body>
</html>
`))

type noticeFact struct {
	Label string
	Text  template.HTML
}

// renderNotice renders the notice in its language (English for any language not written). The
// contact and the retention come from the appliance: escaped, and each wrapped in <bdi>. The
// button reads "I have read this notice" when it sends the ack (pending) and "Close" otherwise.
func renderNotice(n ipc.ActivityNotice, pending bool, ackPath string) ([]byte, error) {
	w, lang := trayWords(n.Lang)
	dir := "ltr"
	if lang == "ar" {
		dir = "rtl"
	}
	values := map[string]string{"{N}": strconv.Itoa(n.RetentionDays), "{contact}": n.Contact}
	fill := func(s string) template.HTML {
		if lang == "ar" && daysShown(n.RetentionDays) {
			s = arabicDays(s, n.RetentionDays)
		}
		var b strings.Builder
		for s != "" {
			i, key := len(s), ""
			for k := range values {
				if j := strings.Index(s, k); j >= 0 && j < i {
					i, key = j, k
				}
			}
			b.WriteString(template.HTMLEscapeString(s[:i]))
			if key == "" {
				break
			}
			b.WriteString("<bdi>" + template.HTMLEscapeString(values[key]) + "</bdi>")
			s = s[i+len(key):]
		}
		return template.HTML(b.String())
	}
	button := w["tray.activity.notice.close"]
	if pending {
		button = w["tray.activity.notice.ack"]
	}
	var facts []noticeFact
	for _, k := range []string{"recorded", "also", "never", "who", "kept"} {
		text := w["tray.activity.notice."+k]
		if k == "kept" {
			if !daysShown(n.RetentionDays) {
				text = w["tray.activity.notice.keptDigits"]
			}
			text += " " + w["tray.activity.notice.keptCase"]
		}
		facts = append(facts, noticeFact{w["tray.activity.notice."+k+"Label"], fill(text)})
	}
	var buf bytes.Buffer
	err := noticePage.Execute(&buf, map[string]any{
		"Lang": lang, "Dir": dir, "Title": w["tray.activity.notice.title"],
		"Intro": w["tray.activity.notice.intro"], "When": w["tray.activity.notice.when"], "Again": w["tray.activity.notice.again"],
		"Facts": facts, "NoBlock": w["tray.activity.notice.noBlock"],
		"QuestionsLabel": w["tray.activity.notice.questionsLabel"], "Questions": fill(w["tray.activity.notice.questions"]),
		"Button": button, "AckPath": ackPath, "Version": n.Version,
	})
	return buf.Bytes(), err
}

// The notice says "N days" with a day word only inside the retention range the agent accepts
// (activity.MinRetentionDays and MaxRetentionDays: a block outside it turns the record off). The
// tray holds the rule on its own: any other N shows the digit-only form (CTO ruling on the AS-7
// round-2 open points).
const shownDaysMin, shownDaysMax = 7, 90

func daysShown(n int) bool { return n >= shownDaysMin && n <= shownDaysMax }

// arabicDays puts the Arabic day word that agrees with n, for n in 7 to 90 only (CTO ruling W7
// AS-7 words + Arabic): the table holds the 11-and-above form «{N} يومًا»; 7 to 10 take the plural
// «{N} أيام». Never the shorthand «{N} يوم».
func arabicDays(s string, n int) string {
	if n <= 10 {
		return strings.ReplaceAll(s, "{N} يومًا", "{N} أيام")
	}
	return s
}
