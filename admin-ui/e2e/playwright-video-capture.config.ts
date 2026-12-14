import { defineConfig, devices } from "@playwright/test"

const uiBase = (process.env.E2E_UI_URL || "http://127.0.0.1:8080").replace(/\/$/, "")

export default defineConfig({
  testDir: ".",
  testMatch: "**/capture-video-demo-screenshots.spec.ts",
  outputDir: "/tmp/swg-pw-video-capture-results",
  fullyParallel: false,
  workers: 1,
  timeout: 120_000,
  reporter: [["list"]],
  projects: [
    {
      name: "video-capture",
      use: {
        ...devices["Desktop Chrome"],
        baseURL: uiBase,
        viewport: { width: 1440, height: 900 },
      },
    },
  ],
})
