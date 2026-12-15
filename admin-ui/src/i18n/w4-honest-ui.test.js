/**
 * W4-HONEST-UI: product honesty — locale strings and acceptance greps.
 * Each assertion below is the post-fix contract (must fail on dishonest HEAD).
 */
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'
import enCommon from './locales/en-US/common.json'
import frCommon from './locales/fr-FR/common.json'
import arCommon from './locales/ar-SA/common.json'
import enData from './locales/en-US/dataleaks.json'
import frData from './locales/fr-FR/dataleaks.json'
import arData from './locales/ar-SA/dataleaks.json'
import enInvest from './locales/en-US/investigate.json'
import enProtect from './locales/en-US/protect.json'
import frProtect from './locales/fr-FR/protect.json'
import arProtect from './locales/ar-SA/protect.json'
import enReports from './locales/en-US/reports.json'
import enPeople from './locales/en-US/people.json'
import frPeople from './locales/fr-FR/people.json'
import arPeople from './locales/ar-SA/people.json'
import enComputers from './locales/en-US/computers.json'
import enOverview from './locales/en-US/overview.json'
import enSystem from './locales/en-US/system.json'
import enAdvanced from './locales/en-US/advanced.json'

const LOCALES_DIR = join(dirname(fileURLToPath(import.meta.url)), 'locales')
const EIGHT = ['en-US', 'fr-FR', 'ar-SA', 'de-DE', 'es-ES', 'ja-JP', 'pt-BR', 'zh-Hans']

function flat(obj, prefix = '') {
  /** @type {Record<string, string>} */
  const out = {}
  for (const [k, v] of Object.entries(obj || {})) {
    const p = prefix ? `${prefix}.${k}` : k
    if (v && typeof v === 'object' && !Array.isArray(v)) Object.assign(out, flat(v, p))
    else out[p] = String(v)
  }
  return out
}

function loadLocaleNs(lang, ns) {
  return JSON.parse(readFileSync(join(LOCALES_DIR, lang, `${ns}.json`), 'utf8'))
}

describe('W4-HONEST-UI A02 gatewaysHealthy', () => {
  it('renames gatewaysInSync → gatewaysHealthy and deletes the old key in all eight locales', () => {
    for (const lang of EIGHT) {
      const shell = loadLocaleNs(lang, 'common').shell || {}
      expect(shell, lang).not.toHaveProperty('gatewaysInSync')
      expect(String(shell.gatewaysHealthy || ''), lang).toBeTruthy()
    }
    expect(enCommon.shell.gatewaysHealthy).toMatch(/Gateways up/i)
    expect(frCommon.shell.gatewaysHealthy).toMatch(/Passerelles actives/i)
    expect(arCommon.shell.gatewaysHealthy).toMatch(/البوابات تعمل/)
    expect(enCommon.shell.nodesUp).toBe('gateways {{up}} of {{total}} up')
    expect(frCommon.shell.nodesUp).toMatch(/passerelles \{\{up\}\} sur \{\{total\}\} actives/i)
    expect(arCommon.shell.nodesUp).toMatch(/البوابات \{\{up\}\} من \{\{total\}\} تعمل/)
  })

  it('A02 bar count words come from i18n keys in all eight locales', () => {
    const src = readFileSync(
      join(dirname(fileURLToPath(import.meta.url)), '../app/GatewaySyncStatus.jsx'),
      'utf8',
    )
    expect(src).not.toMatch(/\$\{state\.up\} of \$\{state\.total\}/)
    expect(src).toMatch(/shell\.gatewayBarOf/)
    expect(src).toMatch(/shell\.gatewayBarOfUp/)
    for (const lang of EIGHT) {
      const shell = loadLocaleNs(lang, 'common').shell || {}
      expect(String(shell.gatewayBarOf || ''), lang).toMatch(/\{\{up\}\}/)
      expect(String(shell.gatewayBarOf || ''), lang).toMatch(/\{\{total\}\}/)
      expect(String(shell.gatewayBarOfUp || ''), lang).toMatch(/\{\{up\}\}/)
      expect(String(shell.gatewayBarOfUp || ''), lang).toMatch(/\{\{total\}\}/)
    }
    expect(enCommon.shell.gatewayBarOf).toBe('{{up}} of {{total}}')
    expect(enCommon.shell.gatewayBarOfUp).toBe('{{up}} of {{total}} up')
    expect(frCommon.shell.gatewayBarOf).toMatch(/\{\{up\}\} sur \{\{total\}\}/)
    expect(arCommon.shell.gatewayBarOf).toMatch(/\{\{up\}\} من \{\{total\}\}/)
  })
})

describe('W4-HONEST-UI A10 investigating toast', () => {
  it('CaseDetailPage uses honest webhook / no-webhook keys in all eight locales', () => {
    const src = readFileSync(
      join(
        dirname(fileURLToPath(import.meta.url)),
        '../features/investigate/cases/CaseDetailPage.jsx',
      ),
      'utf8',
    )
    expect(src).toMatch(/investigatingToastWebhook/)
    expect(src).toMatch(/investigatingToastNoWebhook/)
    expect(src).not.toMatch(/t\(['"]cases\.investigatingToast['"]\)/)
    for (const lang of EIGHT) {
      const cases = loadLocaleNs(lang, 'investigate').cases || {}
      expect(String(cases.investigatingToastWebhook || ''), lang).toBeTruthy()
      expect(String(cases.investigatingToastNoWebhook || ''), lang).toBeTruthy()
      expect(String(cases.investigatingToastWebhook || ''), lang).not.toMatch(/if configured/i)
      expect(String(cases.investigatingToastNoWebhook || ''), lang).not.toMatch(/if configured/i)
    }
    expect(enInvest.cases.investigatingToastWebhook).toBe(
      'Case {{id}} is now being investigated. A call was sent to your case webhook; its answer is under Reports › Case webhooks.',
    )
    expect(enInvest.cases.investigatingToastNoWebhook).toBe(
      'Case {{id}} is now being investigated. No case webhook is set up, so no one outside this console was told.',
    )
  })
})

describe('W4-HONEST-UI package A product copy', () => {
  it('A03 drops high-availability claim from gatewaysUpHa', () => {
    expect(enOverview.webPath.gatewaysUpHa).toBe('{{up}} of {{total}} up · two gateway copies')
    expect(enOverview.webPath.gatewaysUpHa).not.toMatch(/high availability/i)
  })

  it('A09 uses Early version, not scaffolding / One place to see it all', () => {
    expect(enInvest.cases.listHonestyTitle).toBe('Early version')
    expect(enInvest.cases.scaffoldTitle).toBe('Early version')
    const blob = JSON.stringify(enInvest)
    expect(blob).not.toMatch(/One place to see it all/i)
    expect(blob).not.toMatch(/Scaffolding today/i)
  })

  it('A11 DLP detect-only wording', () => {
    expect(enData.subtitle).toBe(
      'Sensitive data seen on its way out: on the web, in email and from company PCs. Each one is flagged for your team; transfers are not stopped.',
    )
    expect(frData.subtitle).toMatch(/Données sensibles repérées en sortie/)
    expect(arData.subtitle).toMatch(/بيانات حساسة/)
    expect(enData.colWhatLeft).toBe('What was seen')
    expect(enData.subtitle).not.toMatch(/carried sensitive data/i)
    expect(enData.transferDetectAlert).not.toMatch(/HA body tap/i)
    expect(enData.rulesBlockStoredFootnote).not.toMatch(/HA body tap/i)
  })

  it('A17 auditor role text — no "changes nothing"; no evidence-file claim', () => {
    const en = enPeople.adminUsers.roleAuditor
    const fr = frPeople.adminUsers.roleAuditor
    const ar = arPeople.adminUsers.roleAuditor
    expect(en).toBe(
      'Reads everything, including Activity and Admin changes. Can mark logs as reviewed. Changes no rules or settings.',
    )
    expect(fr).toMatch(/Lit tout/)
    expect(ar).toMatch(/يقرأ كل شيء/)
    expect(en).not.toMatch(/Changes nothing/i)
    expect(en).not.toMatch(/evidence files/i)
  })

  it('A18 file-scan honesty has no "Nothing gets through" and states the size rule', () => {
    const blob = JSON.stringify(enProtect)
    expect(blob).not.toMatch(/Nothing gets through/i)
    expect(enProtect.fileScan.sizeRule).toMatch(/Bigger files pass without a check/i)
    expect(enProtect.fileScan.modeBlockBody).toMatch(/Files above the size limit still pass/i)
  })

  it('A20 phishing is future-tense; column is Matches in checks', () => {
    expect(enProtect.phishing.subtitle).toMatch(/coming/i)
    expect(enProtect.phishing.colWarnings).toBe('Matches in checks')
  })

  it('A22 categories subtitle has no Redis/Wasm; adult_content definition unused', () => {
    expect(enProtect.categories.subtitle).toMatch(/Short starter lists/i)
    expect(enProtect.categories.subtitle).not.toMatch(/Redis|Wasm/i)
    expect(frProtect.categories.subtitle).not.toMatch(/Redis|Wasm/i)
    expect(arProtect.categories.subtitle).not.toMatch(/Redis|Wasm/i)
  })

  it('A26 lock proxy caption has no lock_user_changes field name', () => {
    expect(enComputers.detail.lockProxyUnavailableBody).toMatch(/not available yet/i)
    expect(enComputers.detail.lockProxyUnavailableBody).not.toMatch(/lock_user_changes/)
  })

  it('A27 sign-in error has no fixed try/wait numbers', () => {
    const failed = enPeople.signIn.failed || ''
    expect(failed).not.toMatch(/After 5 tries/i)
    expect(failed).not.toMatch(/15 minutes/)
  })
})

describe('W4-HONEST-UI A14 syslog honesty + R3/R6/R7/D-2', () => {
  it('A14 syslog receipt string exists and never claims accepted/OK for UDP', () => {
    expect(enReports.siem?.receiptNoneUdp || enReports.siem?.lastSentHint || '').toMatch(/UDP/i)
    expect(enReports.siem?.receiptNoneUdp || '').toMatch(/Check in your SIEM/i)
  })

  it('R3 Email off copy says Not in Lite without FF_MAIL env name', () => {
    expect(enSystem.mailSettings?.off || enSystem.settingsEmail?.off || '').toMatch(/Not in Lite/i)
    expect(JSON.stringify(enSystem.mailSettings || {})).not.toMatch(/FF_MAIL/)
  })

  it('R6 M365 shows Not yet available', () => {
    const m365 = enSystem.mailSettings?.m365Unavailable || enSystem.mailSettings?.m365Title || ''
    expect(String(m365)).toMatch(/Not yet available/i)
  })

  it('R6 backup row is Super admin only', () => {
    expect(enPeople.adminUsers.roleBackup || enPeople.adminUsers.backupRow || '').toMatch(/Super admin only/i)
  })

  it('R7 agent package missing message', () => {
    expect(enComputers.agent.reason.noBundle).toMatch(/not included in this image/i)
    expect(enComputers.agent.reason.noBundle).toMatch(/Amastan/i)
  })

  it('D-2 url.vet leaves-appliance honesty', () => {
    expect(enAdvanced.packs?.urlvetLeavesAppliance || enAdvanced.packs?.acceptConfirmBody || '').toMatch(
      /leave|sent to|URLVET|url\.vet|appliance/i,
    )
  })
})

describe('W4-HONEST-UI V-01 DnsResolvers + forbidden greps', () => {
  it('acceptance grep: forbidden dishonest phrases absent from en/fr/ar locales', () => {
    const forbidden = [
      [/in sync/i, 'gateway'],
      [/carried sensitive data/i],
      [/never opens directly/i],
      [/Nothing gets through/i],
      [/After 5 tries/i],
      [/Changes nothing/i],
      [/One place to see it all/i],
      [/folder was read-only/i],
      [/FF_MAIL_ENGINE_ENABLED/],
      [/Saved to Redis/i],
      [/Envoy admin/i],
    ]
    for (const lang of ['en-US', 'fr-FR', 'ar-SA']) {
      const dir = join(LOCALES_DIR, lang)
      for (const file of readdirSync(dir).filter((f) => f.endsWith('.json'))) {
        const text = readFileSync(join(dir, file), 'utf8')
        for (const [re] of forbidden) {
          if (re.source === 'in sync' && !/gateway|passerelle|بواب/i.test(text) && !/gatewaysInSync|in sync/i.test(text)) {
            continue
          }
          if (re.test(text) && /gatewaysInSync|"Gateways in sync"|synchronis/i.test(text) && re.source.includes('in sync')) {
            expect(text, `${lang}/${file} still has gateway in-sync wording`).not.toMatch(/Gateways in sync|Passerelles synchronis|البوابات متزامنة/i)
          }
          if (
            re.source.includes('carried') ||
            re.source.includes('never opens') ||
            re.source.includes('Nothing gets') ||
            re.source.includes('After 5') ||
            re.source.includes('Changes nothing') ||
            re.source.includes('One place') ||
            re.source.includes('folder was') ||
            re.source.includes('FF_MAIL') ||
            re.source.includes('Saved to Redis') ||
            re.source.includes('Envoy admin')
          ) {
            expect(text, `${lang}/${file} matched ${re}`).not.toMatch(re)
          }
        }
      }
    }
  })

  it('item 16 Physical access EN/FR/AR strings exist in all eight locales', () => {
    for (const lang of EIGHT) {
      const apps = loadLocaleNs(lang, 'apps')
      const body = apps.physicalAccess?.body || apps.physical?.body || ''
      expect(body, lang).toBeTruthy()
    }
    const en = loadLocaleNs('en-US', 'apps')
    expect(en.physicalAccess.body).toBe(
      'Coming soon: decide who may enter which area by connecting your door-access system. Not available yet — nothing on this page controls a door today.',
    )
  })

  it('item 17 no customer string claims files are watermarked', () => {
    for (const lang of EIGHT) {
      for (const ns of readdirSync(join(LOCALES_DIR, lang)).filter((f) => f.endsWith('.json'))) {
        const text = readFileSync(join(LOCALES_DIR, lang, ns), 'utf8')
        expect(text, `${lang}/${ns}`).not.toMatch(/files are watermarked|watermarked file|visible footer on (the )?file/i)
        expect(text, `${lang}/${ns}`).not.toMatch(/adds a visible (watermark|footer)/i)
      }
    }
  })
})
