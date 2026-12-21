// W6F-LABA-SIGNIN (LABA-09): show the "company sign-in is not answering" page in the console's
// language (the same choice the console stores, src/i18n/index.js STORAGE_KEY), else the
// browser's. English, French and Arabic are written by hand; other languages read English.
// A separate file because the page's Content-Security-Policy allows no inline script.
;(function () {
  var pick = ''
  try {
    pick = window.localStorage.getItem('swg-ui-locale') || ''
  } catch (e) {
    pick = ''
  }
  if (!pick && window.navigator) pick = window.navigator.language || ''
  var lang = String(pick).slice(0, 2).toLowerCase()
  if (lang !== 'fr' && lang !== 'ar') lang = 'en'
  var sections = document.querySelectorAll('section[data-lang]')
  for (var i = 0; i < sections.length; i++) {
    sections[i].hidden = sections[i].getAttribute('data-lang') !== lang
  }
  var shown = document.querySelector('section[data-lang="' + lang + '"]')
  if (shown) {
    document.documentElement.lang = lang
    document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr'
    var h1 = shown.querySelector('h1')
    if (h1) document.title = h1.textContent
  }
})()
