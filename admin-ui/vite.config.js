import path from 'node:path'
import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'
import { spaProxyBypass } from './vite-spa-proxy-bypass.js'

function _envFlagOn(value) {
  const s = String(value ?? '')
    .trim()
    .toLowerCase()
  return s === '1' || s === 'true' || s === 'yes' || s === 'on'
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const sidecarProxyTarget = (env.VITE_SIDECAR_PROXY_TARGET || 'http://127.0.0.1:8000').replace(/\/$/, '')
  const grafanaProxyTarget = (env.VITE_GRAFANA_PROXY_TARGET || 'http://127.0.0.1:3002').replace(/\/$/, '')

  /** When the sidecar is down or the port is wrong (HA publishes sidecar-a on 8010), http-proxy often surfaces HTTP 500 — make that debuggable. */
  function sidecarProxyConfigure() {
    return {
      configure(proxy) {
        proxy.on('error', (err, _req, res) => {
          const code = err && typeof err === 'object' && 'code' in err ? String(err.code) : ''
          const msg = err && typeof err === 'object' && 'message' in err ? String(err.message) : String(err)
          const body = JSON.stringify({
            error: 'vite_dev_proxy',
            code: code || undefined,
            message: msg,
            proxy_target: sidecarProxyTarget,
            hint:
              'Set VITE_SIDECAR_PROXY_TARGET to your sidecar URL. Unified compose: single profile → :8000; HA profile (sidecar-a) → :8010.',
          })
          if (res && !res.headersSent && typeof res.writeHead === 'function') {
            res.writeHead(502, { 'Content-Type': 'application/json; charset=utf-8' })
            res.end(body)
          }
        })
        proxy.on('proxyReq', (proxyReq) => {
          proxyReq.setTimeout(30_000, () => {
            proxyReq.destroy()
          })
        })
        proxy.on('close', (_res, _socket, _head) => {
          /* keep listener registered so proxy stays alive across upstream restarts */
        })
      },
    }
  }
  // EMFILE on Linux: too many inotify watches. Polling avoids native watchers (slightly higher CPU, far fewer FDs).
  const pollOff = _envFlagOn(env.VITE_USE_FS_WATCH) || _envFlagOn(process.env.VITE_USE_FS_WATCH)
  const usePolling =
    !pollOff &&
    (_envFlagOn(env.VITE_USE_POLLING) ||
      _envFlagOn(process.env.VITE_USE_POLLING) ||
      _envFlagOn(process.env.CHOKIDAR_USEPOLLING) ||
      process.platform === 'linux')

  /** Same-origin OIDC discovery in dev/preview — avoids browser CORS on direct `fetch(http://localhost:8080/...)`. */
  const oidcProbeProxies = {
    '/__oidc_probe/8080': {
      target: 'http://127.0.0.1:8080',
      changeOrigin: true,
      rewrite: (p) => p.replace(/^\/__oidc_probe\/8080/, '') || '/',
    },
    '/__oidc_probe/8090': {
      target: 'http://127.0.0.1:8090',
      changeOrigin: true,
      rewrite: (p) => p.replace(/^\/__oidc_probe\/8090/, '') || '/',
    },
  }

  const backendProxies = {
    '/api': {
      target: sidecarProxyTarget,
      changeOrigin: true,
      ...sidecarProxyConfigure(),
    },
    '/admin': {
      target: sidecarProxyTarget,
      changeOrigin: true,
      ...sidecarProxyConfigure(),
      // React route `/admin` (user management) must not hit sidecar GET /admin (404 JSON).
      bypass: spaProxyBypass(['/admin', '/admins', '/admin-changes', '/administration']),
    },
    '/classify': {
      target: sidecarProxyTarget,
      changeOrigin: true,
      ...sidecarProxyConfigure(),
    },
    '/appeal': {
      target: sidecarProxyTarget,
      changeOrigin: true,
      ...sidecarProxyConfigure(),
      // Prefix `/appeal` would otherwise swallow SPA `/appeals` (block appeals console).
      bypass: spaProxyBypass(['/appeals']),
    },
    '/grafana': {
      target: grafanaProxyTarget,
      changeOrigin: true,
      rewrite: (p) => p.replace(/^\/grafana/, '') || '/',
    },
  }

  const devProxies = { ...backendProxies, ...oidcProbeProxies }

  console.info(
    `[vite] /api,/admin,/classify,/appeal → ${sidecarProxyTarget} (override with VITE_SIDECAR_PROXY_TARGET)`,
  )
  console.info(
    `[vite] /grafana → ${grafanaProxyTarget} (override with VITE_GRAFANA_PROXY_TARGET; single Grafana :3002, HA :3001)`,
  )

  // CSP on `vite preview` only. Dev server must not set script-src 'self' alone — Vite's inline
  // @vitejs/plugin-react preamble is blocked and React never mounts (blank white screen).
  const cspHeader = "default-src 'self'; script-src 'self'; connect-src 'self'"

  return {
    plugins: [react(), tailwindcss()],
    build: {
      sourcemap: false,
      rollupOptions: {
        output: {
          manualChunks: {
            vendor: ['react', 'react-dom', 'react-router-dom'],
            query: ['@tanstack/react-query'],
          },
        },
      },
    },
    resolve: {
      alias: {
        '@': path.resolve(__dirname, './src'),
      },
    },
    server: {
      watch: {
        ignored: [
          '**/node_modules/**',
          '**/dist/**',
          '**/.git/**',
          '**/coverage/**',
          '**/.vite/**',
          '**/*.pem',
        ],
        ...(usePolling ? { usePolling: true, interval: 1500 } : {}),
      },
      proxy: devProxies,
    },
    preview: {
      headers: {
        'Content-Security-Policy': cspHeader,
      },
      proxy: devProxies,
    },
    test: {
      environment: 'node',
      include: ['src/**/*.test.js', 'src/**/*.test.jsx', 'vite-spa-proxy-bypass.test.js'],
      // W8 console switch: existing tests run with the switch on (see the file).
      setupFiles: ['src/test/consoleW8On.setup.js'],
    },
  }
})
