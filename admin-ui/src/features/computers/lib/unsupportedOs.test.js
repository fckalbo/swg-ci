import { describe, expect, it } from 'vitest'
import i18n from '@/i18n/index.js'
import { channelErrorCodes, refusalText, unsupportedOsCodes } from './unsupportedOs.js'

// W7-LINUX R2: the agent reports what its operating system cannot do yet as "<area>:unsupported_os"
// in the ack's refused list, kept as telemetry.refused on the endpoint row
// (sidecar/app/pilot/desired_state.py). The console must pick those out.
describe('unsupportedOsCodes', () => {
  it('returns the *:unsupported_* codes, once each, sorted', () => {
    const row = {
      telemetry: {
        refused: ['network:unsupported_os', 'ca:not_pinned', 'dns:unsupported_os', 'network:unsupported_os'],
      },
    }
    expect(unsupportedOsCodes(row)).toEqual(['dns:unsupported_os', 'network:unsupported_os'])
  })

  it('is empty for a PC that refused nothing for its OS, or sent no list', () => {
    expect(unsupportedOsCodes({ telemetry: { refused: ['software:chrome:unsigned'] } })).toEqual([])
    expect(unsupportedOsCodes({ telemetry: {} })).toEqual([])
    expect(unsupportedOsCodes({})).toEqual([])
    expect(unsupportedOsCodes(null)).toEqual([])
    expect(unsupportedOsCodes({ telemetry: { refused: 'network:unsupported_os' } })).toEqual([])
  })
})

// W7-LINUX L7: the Linux areas say *why* with "<area>:unsupported_<reason>" (the system cannot do
// it here: Wayland, no nftables, no tray host) and "<area>:error_<reason>" (it should work and does
// not). The filter kept only ":unsupported_os", so the console hid every one of them.
const UNSUPPORTED = [
  'browser:unsupported_os',
  'ca:unsupported_os',
  'dlp_clipboard:unsupported_no_display',
  'dlp_clipboard:unsupported_no_session',
  'dlp_clipboard:unsupported_no_xfixes',
  'dlp_clipboard:unsupported_remote_display',
  'dlp_clipboard:unsupported_wayland',
  'dlp_print:unsupported_no_cups',
  'dlp_print:unsupported_os',
  'dlp_print:unsupported_remote_cups_server',
  'dns:unsupported_os',
  'firewall:unsupported_no_nftables',
  'firewall:unsupported_os',
  'network:unsupported_os',
  'rbi_launch:unsupported_os',
  'session:unsupported_logind_unavailable',
  'session:unsupported_no_dialog',
  'session:unsupported_no_graphical_session',
  'session:unsupported_no_helper',
  'session:unsupported_no_notifications',
  'session:unsupported_os',
  'session:unsupported_tray_no_host',
  'session:unsupported_tray_not_built',
  'software:unsupported_os',
]
const ERRORS = [
  'dlp_clipboard:error_x11_connect',
  'dlp_clipboard:error_x11_lost',
  'dlp_clipboard:error_x11_setup',
  'dlp_print:error_bad_status',
  'dlp_print:error_cups_http_500',
  'dlp_print:error_cups_unreachable',
  'dlp_print:error_ipp_0x0403',
  'dlp_print:error_ipp_malformed',
  'dlp_print:error_not_started',
  'dlp_removable:error_no_mount_table',
  'dlp_removable:error_not_started',
]

describe('every <area>:unsupported_<reason> and <area>:error_<reason> code', () => {
  const row = {
    telemetry: {
      refused: [...ERRORS, ...UNSUPPORTED, 'software:chrome:unsigned', 'software:amastan-agent:downgrade', 'ca:not_pinned'],
    },
  }

  it('lists each unsupported code, and each error code apart, once and sorted', () => {
    expect(unsupportedOsCodes(row)).toEqual([...UNSUPPORTED].sort())
    expect(channelErrorCodes(row)).toEqual([...ERRORS].sort())
    expect(channelErrorCodes({ telemetry: { refused: ['software:chrome:install_failed'] } })).toEqual([])
    expect(channelErrorCodes(null)).toEqual([])
  })

  it.each(['en-US', 'fr-FR', 'ar-SA'])('says each one in plain words in %s', (locale) => {
    const t = i18n.getFixedT(locale, 'computers')
    for (const code of [...UNSUPPORTED, ...ERRORS]) {
      const text = refusalText(code, t)
      expect(text, `${locale} ${code}`).toBeTruthy()
      expect(text, `${locale} ${code}`).not.toContain(code)
      expect(text, `${locale} ${code}`).not.toMatch(/refused\.|unsupported_|error_/)
    }
  })

  it('names the area and the reason', () => {
    const t = i18n.getFixedT('en-US', 'computers')
    expect(refusalText('dlp_clipboard:unsupported_wayland', t)).toMatch(/clipboard/i)
    expect(refusalText('dlp_clipboard:unsupported_wayland', t)).toMatch(/Wayland/)
    expect(refusalText('firewall:unsupported_no_nftables', t)).toMatch(/nftables/)
    expect(refusalText('session:unsupported_tray_no_host', t)).toMatch(/tray/i)
    const fr = i18n.getFixedT('fr-FR', 'computers')
    expect(refusalText('dlp_clipboard:unsupported_wayland', fr)).toMatch(/presse-papiers/i)
    const ar = i18n.getFixedT('ar-SA', 'computers')
    expect(refusalText('dlp_clipboard:unsupported_wayland', ar)).toMatch(/Wayland/)
  })

  it('still says something honest for a reason this console does not know yet', () => {
    const t = i18n.getFixedT('en-US', 'computers')
    expect(refusalText('usb:unsupported_brand_new_reason', t)).toBeTruthy()
    expect(refusalText('usb:error_brand_new_reason', t)).toBeTruthy()
  })
})
