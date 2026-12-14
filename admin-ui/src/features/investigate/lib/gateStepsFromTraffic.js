import { plainVerdictLabel } from './plainVerdictLabel.js'

/** Decisions the proxy takes before (or instead of) the four gates. */
const PROXY_DECIDED = new Set(['connect_policy', 'port_refused', 'degraded'])

/**
 * Four gate steps for a traffic log row from ``decided_by`` / ``ai_used`` (no score inference).
 *
 * W2-PF10 (finding 21): a row the gateway answered from its cache (``decided_by`` l2_cache) shows the gate
 * that decided the first time (``cached_from``); without it, no gate is claimed ("not recorded"). A proxy
 * decision (a refused or allowed connection, a port, a degraded check) did not pass through the gates.
 * Never "not on any list" for a row the lists were not asked about.
 * @param {Record<string, unknown> | null | undefined} row
 * @param {(key: string, opts?: Record<string, unknown>) => string} t
 */
export function gateStepsFromTraffic(row, t) {
  const verdict = String(row?.action || row?.verdict || '').toLowerCase()
  const decidedRaw = String(row?.decided_by || '').trim()
  const reason = String(row?.reason || '').toLowerCase()
  const score = row?.final_score ?? row?.score
  const timeout = Boolean(row?.triton_timeout)
  const aiUsed = row?.ai_used === true || row?.ai_used === 'true' || row?.ai_used === 1
  const cached = decidedRaw === 'l2_cache'
  const decided = cached ? String(row?.cached_from || '').trim() : decidedRaw
  const listedTunnel =
    decidedRaw === 'connect_policy' && !verdict.startsWith('block') && (reason.includes('whitelist') || reason.includes('allowlist'))
  const final = finalVariant(verdict, timeout)
  const verdictStep = { variant: final, label: t('gate.verdict'), note: plainVerdictLabel(verdict, t) }

  if ((cached && !decided) || (PROXY_DECIDED.has(decidedRaw) && !listedTunnel)) {
    const note = cached ? t('gate.notRecorded') : t('gate.notChecked')
    return [
      { variant: 'skipped', label: t('gate.lists'), note },
      { variant: 'skipped', label: t('gate.categories'), note },
      { variant: 'skipped', label: t('gate.ai'), note },
      verdictStep,
    ]
  }

  const reasonSays = cached ? '' : reason
  let lists = 'passed'
  if (decided === 'allow_list' || decided === 'suffix_allow' || listedTunnel || reasonSays.includes('whitelist') || reasonSays.includes('allowlist')) {
    lists = 'decided-allow'
  }
  if (decided === 'block_list' || reasonSays.includes('blocklist')) lists = 'decided-block'
  if (decided === 'override' || reasonSays.includes('override')) {
    lists = verdict.startsWith('block') ? 'decided-block' : 'decided-allow'
  }

  let categories = timeout ? 'timeout' : 'passed'
  if (!timeout && (decided === 'category' || decided === 'sector_pack' || reasonSays.includes('category'))) {
    categories = verdict.startsWith('block') ? 'decided-block' : 'decided-allow'
  }

  const scorePresent = score != null && score !== ''
  const reasonImpliesAi =
    reasonSays.includes('triton') || reasonSays.includes('model') || /\bml\b/.test(reasonSays) || reasonSays.includes('classifier')
  // Prefer explicit ai_used / decided_by; legacy rows may still say "triton" in reason.
  // Never treat a bare score as AI (F-091).
  const aiDecided = !timeout && (aiUsed || decided === 'ai' || reasonImpliesAi)
  let ai = 'passed'
  if (timeout) ai = 'timeout'
  else if (aiDecided) {
    if (verdict.startsWith('block') || verdict === 'rbi') ai = 'decided-block'
    else if (verdict === 'allow') ai = 'decided-allow'
  }

  const aiNote = timeout
    ? t('gate.aiTimeout')
    : aiDecided && scorePresent
      ? t('gate.aiScore', { score: Number(score).toFixed(2) })
      : t('gate.aiNote')
  const listsNote = lists === 'passed' ? t('gate.notOnLists') : cached ? t('gate.listsCached') : t('gate.listsNote')

  return [
    { variant: lists, label: t('gate.lists'), note: listsNote },
    { variant: categories, label: t('gate.categories'), note: t('gate.categoriesNote') },
    { variant: ai, label: t('gate.ai'), note: aiNote },
    verdictStep,
  ]
}

function finalVariant(verdict, timeout) {
  if (verdict.startsWith('block')) return 'verdict-block'
  if (verdict === 'rbi') return 'verdict-safe'
  if (timeout && verdict === 'allow') return 'verdict-allow'
  return 'verdict-allow'
}
