import { vi } from 'vitest'

/**
 * The W8 console switch (SWG_CONSOLE_W8) is off by default on the appliance. Existing tests describe the
 * console as shipped with the switch on, so they run with it on and keep their assertions unchanged.
 * The switch's own tests re-mock or unmock this module: app/consoleW8.test.jsx (the real read, fail
 * closed) and app/consoleSwitch.w8.test.jsx (off / on / not known renders).
 */
vi.mock('@/app/consoleW8.js', async (importOriginal) => ({
  ...(await importOriginal()),
  useConsoleW8: () => ({ ready: true, on: true }),
}))
