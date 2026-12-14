// AI-SWG pilot PAC — point browsers at local HAProxy gateway (fail-closed).
// Install: OS proxy settings → "Automatic proxy configuration URL" → file:///.../config/pilot-proxy.pac
// Trust: import repo certs/ca.crt into system/browser trust store (see scripts/install-pilot-ca.sh).
// No DIRECT fallback to the public WAN when the SWG proxy is unavailable.

function FindProxyForURL(url, host) {
  if (isPlainHostName(host) ||
      shExpMatch(host, "localhost") ||
      shExpMatch(host, "127.0.0.1") ||
      shExpMatch(host, "*.local")) {
    return "DIRECT";
  }
  // Fail closed: only the SWG gateway; no trailing DIRECT bypass.
  return "PROXY 127.0.0.1:80; PROXY 127.0.0.1:443";
}
