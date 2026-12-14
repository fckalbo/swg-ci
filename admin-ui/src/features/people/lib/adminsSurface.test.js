import { describe, expect, it } from 'vitest'
import { adminsSurface } from './adminsSurface.js'

describe('adminsSurface', () => {
  it('auditor-equivalent (no admin) is denied at route gate', () => {
    expect(adminsSurface({ hydrated: true, isAdmin: false, isSuperadmin: false })).toBe('denied')
  })
  it('admin without superadmin sees U04 not-allowed surface', () => {
    expect(adminsSurface({ hydrated: true, isAdmin: true, isSuperadmin: false })).toBe('notAllowed')
  })
  it('superadmin sees list', () => {
    expect(adminsSurface({ hydrated: true, isAdmin: true, isSuperadmin: true })).toBe('list')
  })
})
