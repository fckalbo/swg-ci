import { describe, expect, it } from 'vitest'
import { defaultDirectoryTab, directoryTabAllowed, normalizeDirectoryTab } from './directoryTabs.js'

describe('normalizeDirectoryTab', () => {
  it('maps legacy configuration and users tabs', () => {
    expect(normalizeDirectoryTab('configuration')).toBe('connection')
    expect(normalizeDirectoryTab('users')).toBe('people')
  })
  it('accepts canonical tabs', () => {
    expect(normalizeDirectoryTab('import')).toBe('import')
    expect(normalizeDirectoryTab('computers')).toBe('computers')
  })
})

describe('directoryTabAllowed', () => {
  it('gates connection to admins', () => {
    expect(directoryTabAllowed('connection', { showConfig: true, showUsers: false })).toBe(true)
    expect(directoryTabAllowed('connection', { showConfig: false, showUsers: true })).toBe(false)
  })
})

describe('defaultDirectoryTab', () => {
  it('prefers connection when config is available', () => {
    expect(defaultDirectoryTab({ showConfig: true, showUsers: true })).toBe('connection')
  })
})
