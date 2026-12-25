import { formatApiError } from '@/shared/lib/formatApiError.js'

/**
 * W11 s3 round 6/6b directory sync errors (503) → console text in the people namespace. The sidecar's
 * detail.message is English only; these keys carry the ruled en/fr/ar text (FINDING W11-S3-PAGE-NAME).
 * Keep the keys stable: the Import page uses them.
 */
export const DIRECTORY_ERROR_KEYS = [
  'identity.import.errors.policyUnreadable',
  'identity.import.errors.unreadableNotice',
  'identity.import.errors.policyNotSaved',
  'identity.import.errors.snapshotNotSaved',
  'identity.import.errors.snapshotNotSavedSettingsSaved',
]

/** @param {unknown} err */
function detailOf(err) {
  const d = /** @type {any} */ (err)?.response?.data?.detail
  return d && typeof d === 'object' && !Array.isArray(d) ? d : null
}

/**
 * Locale key (people namespace) for a directory sync error, or null for any other error.
 * @param {unknown} err
 * @returns {string | null}
 */
export function directoryErrorKey(err) {
  const d = detailOf(err)
  switch (d?.code) {
    case 'directory_policy_unreadable':
      return 'identity.import.errors.policyUnreadable'
    case 'directory_policy_not_saved':
      return 'identity.import.errors.policyNotSaved'
    case 'directory_snapshot_not_saved':
      // Only an explicit true says the settings were saved; anything else must not claim it.
      return d.settings_saved === true
        ? 'identity.import.errors.snapshotNotSavedSettingsSaved'
        : 'identity.import.errors.snapshotNotSaved'
    default:
      return null
  }
}

/**
 * @param {(key: string) => string} t a people-namespace t
 * @param {unknown} err
 * @returns {string}
 */
export function directoryErrorText(t, err) {
  const key = directoryErrorKey(err)
  return key ? t(key) : formatApiError(err)
}

/** True for the 503 that means the saved sync settings cannot be read (the Import page then shows its notice).
 * @param {unknown} err */
export function isPolicyUnreadable(err) {
  return /** @type {any} */ (err)?.response?.status === 503 && detailOf(err)?.code === 'directory_policy_unreadable'
}
