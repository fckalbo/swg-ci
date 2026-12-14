// AI-SWG pilot PAC for Docker client on swg-network.
// Generated at container start from SWG_PROXY; default gateway: swg-haproxy:80.

function FindProxyForURL(url, host) {
  if (isPlainHostName(host) ||
      shExpMatch(host, "localhost") ||
      shExpMatch(host, "127.0.0.1") ||
      shExpMatch(host, "*.local") ||
      shExpMatch(host, "swg-*") ||
      shExpMatch(host, "*.swg-network")) {
    return "DIRECT";
  }
  return "PROXY __SWG_PROXY_HOST__:__SWG_PROXY_PORT__; DIRECT";
}
