/**
 * Download rows as a CSV file in the browser.
 * @param {string} filename
 * @param {string[]} headers
 * @param {Array<Record<string, unknown>>} rows
 * @param {(row: Record<string, unknown>) => string[]} [mapRow]
 */
export function downloadCsv(filename, headers, rows, mapRow) {
  const escape = (v) => {
    const s = v == null ? '' : String(v)
    if (/[",\n]/.test(s)) return `"${s.replace(/"/g, '""')}"`
    return s
  }
  const lines = [headers.map(escape).join(',')]
  for (const row of rows) {
    const cells = mapRow ? mapRow(row) : headers.map((h) => row[h])
    lines.push(cells.map(escape).join(','))
  }
  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  a.click()
  URL.revokeObjectURL(url)
}
