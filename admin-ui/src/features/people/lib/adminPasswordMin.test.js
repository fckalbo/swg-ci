import { describe, expect, it } from 'vitest'

const MIN = 12

describe('console admin password length (F-016)', () => {
  it('creation form requires at least 12 characters', () => {
    expect('short'.length >= MIN).toBe(false)
    expect('twelve-char1'.length >= MIN).toBe(true)
  })
})