/** Category ids and default domain packs (labels live in protect.json). */
export const CATEGORY_DEFINITIONS = [
  { id: 'gambling', defaults: ['bet365.com', 'draftkings.com', 'pokerstars.com', '888casino.com'] },
  { id: 'social_media', defaults: ['facebook.com', 'instagram.com', 'tiktok.com', 'twitter.com', 'x.com'] },
  {
    id: 'phishing',
    defaults: ['evil-login.example', 'secure-update.fake', 'account-verify.scam'],
  },
  { id: 'adult_content', defaults: ['pornhub.com', 'xvideos.com', 'xhamster.com'] },
]

/** @param {string} id */
export function categoryDefaults(id) {
  return CATEGORY_DEFINITIONS.find((c) => c.id === id)?.defaults ?? []
}
