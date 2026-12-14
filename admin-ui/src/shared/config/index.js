/**
 * Empty string = same-origin (Vite dev proxy forwards `/api` → sidecar).
 * Override with e.g. `VITE_API_BASE_URL=https://console.example.com/api` in prod.
 */
export const API_BASE_URL = import.meta.env.VITE_API_BASE_URL ?? ''
