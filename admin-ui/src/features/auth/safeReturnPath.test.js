import { describe, expect, it } from 'vitest'
import { safeReturnPath } from './safeReturnPath.js'

describe('safeReturnPath (F-193 return-to)', () => {
  it('keeps same-origin console paths', () => {
    expect(safeReturnPath('/admins')).toBe('/admins')
    expect(safeReturnPath('/system/health', '?tab=1')).toBe('/system/health?tab=1')
    expect(safeReturnPath('/people/directory', '', '#conn')).toBe('/people/directory#conn')
  })

  it('rejects other origins and protocol-relative URLs', () => {
    expect(safeReturnPath('https://evil.example/phish')).toBe('/')
    expect(safeReturnPath('http://evil.example/')).toBe('/')
    expect(safeReturnPath('//evil.example/x')).toBe('/')
    expect(safeReturnPath('\\evil.example')).toBe('/')
  })

  it('rejects control characters a browser would strip into //host', () => {
    expect(safeReturnPath('/\t/evil.example')).toBe('/')
    expect(safeReturnPath('/\n/evil.example')).toBe('/')
    expect(safeReturnPath('/admins\u0000')).toBe('/')
    expect(safeReturnPath('/admins?x=1')).toBe('/admins?x=1')
  })

  it('rejects non-path values and auth routes', () => {
    expect(safeReturnPath('')).toBe('/')
    expect(safeReturnPath(null)).toBe('/')
    expect(safeReturnPath('/login')).toBe('/')
    expect(safeReturnPath('/callback')).toBe('/')
    expect(safeReturnPath('admins')).toBe('/')
  })
})
