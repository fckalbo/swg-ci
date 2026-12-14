/** @param {string} text */
export function englishWords(text) {
  return text.match(/[A-Za-z]+/g) || []
}

/** Sliding windows of 3+ consecutive English words from the en-US source string. */
export function englishWordRunsFromEn(enVal, minWords = 3) {
  const words = englishWords(enVal)
  /** @type {string[]} */
  const runs = []
  for (let size = words.length; size >= minWords; size--) {
    for (let i = 0; i + size <= words.length; i++) {
      runs.push(words.slice(i, i + size).join(' '))
    }
  }
  return runs
}

/** @param {string} localeVal @param {string} englishRun */
export function localeContainsEnglishRun(localeVal, englishRun) {
  const needle = englishRun.toLowerCase()
  return localeVal.toLowerCase().includes(needle)
}

/**
 * @param {Record<string, string>} enFlat
 * @param {Record<string, string>} localeFlat
 * @param {(path: string, enVal: string) => boolean} isAllowlisted
 */
export function findEnglishFragmentCopies(enFlat, localeFlat, isAllowlisted) {
  /** @type {string[]} */
  const paths = []
  for (const [path, enVal] of Object.entries(enFlat)) {
    if (isAllowlisted(path, enVal)) continue
    const loc = localeFlat[path]
    if (!loc || loc === enVal) continue
    const runs = englishWordRunsFromEn(enVal, 3)
    if (runs.some((run) => localeContainsEnglishRun(loc, run))) paths.push(path)
  }
  return paths
}
