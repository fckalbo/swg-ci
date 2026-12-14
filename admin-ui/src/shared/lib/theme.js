/** Supported admin UI themes (no system / OS preference). */
export const UI_THEMES = ['light', 'dark']

/** Map stored or legacy values to a concrete light/dark theme. */
export function normalizeTheme(theme) {
  return theme === 'dark' ? 'dark' : 'light'
}
