/**
 * P-t: browser choice lists only images the catalog has — never a hardcoded Chrome/Brave fallback.
 * @param {Array<{image_id?: string, friendly_name?: string, name?: string}>|null|undefined} images
 * @returns {Array<{value: string, label: string, imageId?: string}>}
 */
export function browserOptionsFromImages(images) {
  if (!Array.isArray(images) || images.length === 0) {
    return []
  }
  return images.map((img) => ({
    value: String(img.friendly_name || img.name || img.image_id || '')
      .toLowerCase()
      .trim(),
    label: img.friendly_name || img.name || img.image_id || '',
    imageId: img.image_id,
  })).filter((o) => o.value)
}
