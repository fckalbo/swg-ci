package pac

import (
	"fmt"
	"strings"
)

// Profile mirrors admin client-gateway fields used for PAC generation.
type Profile struct {
	GatewayHost             string
	HTTPPort                int
	HTTPSPort               int
	BypassList              []string
	UpstreamParentProxyHost string
	UpstreamParentProxyPort int
	SourceURL               string
}

func Build(profile Profile) string {
	host := strings.TrimSpace(profile.GatewayHost)
	if host == "" {
		host = "127.0.0.1"
	}
	httpPort := profile.HTTPPort
	if httpPort == 0 {
		httpPort = 80
	}
	httpsPort := profile.HTTPSPort
	if httpsPort == 0 {
		httpsPort = 443
	}

	edge := fmt.Sprintf("PROXY %s:%d", host, httpPort)
	edgeHTTPS := fmt.Sprintf("PROXY %s:%d", host, httpsPort)
	proxyChain := edge + "; " + edgeHTTPS
	if up := strings.TrimSpace(profile.UpstreamParentProxyHost); up != "" && profile.UpstreamParentProxyPort > 0 {
		parent := fmt.Sprintf("PROXY %s:%d", up, profile.UpstreamParentProxyPort)
		proxyChain = edge + "; " + parent + "; " + edgeHTTPS + "; " + parent
	}

	var bypassChecks []string
	for _, entry := range profile.BypassList {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		if strings.HasPrefix(entry, "*.") {
			suffix := strings.ReplaceAll(entry[2:], `"`, `\"`)
			bypassChecks = append(bypassChecks, fmt.Sprintf(`      shExpMatch(host, "*.%s")`, suffix))
		} else {
			safe := strings.ReplaceAll(entry, `"`, `\"`)
			bypassChecks = append(bypassChecks, fmt.Sprintf(`      shExpMatch(host, "%s")`, safe))
		}
	}

	var bypassBlock string
	if len(bypassChecks) > 0 {
		bypassBlock = "  if (isPlainHostName(host) ||\n" + strings.Join(bypassChecks, " ||\n") + ") {\n    return \"DIRECT\";\n  }"
	} else {
		bypassBlock = `  if (isPlainHostName(host)) {
    return "DIRECT";
  }`
	}

	source := strings.TrimSpace(profile.SourceURL)
	if source == "" {
		source = "admin API"
	}

	return fmt.Sprintf(`// AI-SWG client gateway PAC — fetched from %s
function FindProxyForURL(url, host) {
%s
  return "%s";
}
`, source, bypassBlock, proxyChain)
}
