-- PR17d trap-page Envoy warn intercept (road_27 deepen).
-- Facade: Envoy Lua → sidecar GET /classify/phish/interstitial. Warn only — never block.
-- Placeholders: __PR17D_ENABLED__ true|false ; __PR17D_BEARER__ classify JWT

local FF_ENABLED = __PR17D_ENABLED__
local BEARER = "__PR17D_BEARER__"

local function urlencode(s)
  s = string.gsub(s or "", "([^%w%-_%.%~])", function(c)
    return string.format("%%%02X", string.byte(c))
  end)
  return s
end

function envoy_on_request(request_handle)
  if not FF_ENABLED then
    return
  end
  local headers = request_handle:headers()
  local method = headers:get(":method") or "GET"
  if method ~= "GET" and method ~= "HEAD" then
    return
  end
  local host = headers:get(":authority") or headers:get("host") or ""
  host = string.match(host, "^([^:]+)") or host
  if host == "" then
    return
  end
  local path = headers:get(":path") or "/"
  local cookie = headers:get("cookie") or ""
  if string.find(cookie, "amastan_trap_proceed=", 1, true) then
    return
  end
  if string.find(path, "amastan_trap_proceed=1", 1, true) then
    return
  end
  local path_l = string.lower(path)
  if string.find(path_l, "%.css", 1, true) or string.find(path_l, "%.js", 1, true)
      or string.find(path_l, "%.png", 1, true) or string.find(path_l, "%.jpg", 1, true)
      or string.find(path_l, "%.ico", 1, true) or string.find(path_l, "%.woff", 1, true) then
    return
  end

  local url = "https://" .. host .. path
  local req_headers = {
    [":method"] = "GET",
    [":path"] = "/classify/phish/interstitial?url=" .. urlencode(url),
    [":authority"] = "sidecar",
    ["authorization"] = "Bearer " .. BEARER,
    ["x-amastan-phish-source"] = "envoy_lua_pr17d",
  }
  local ok, result_headers, result_body = pcall(function()
    return request_handle:httpCall("sidecar_cluster", req_headers, "", 2000)
  end)
  if not ok or result_headers == nil then
    return
  end
  local status = tostring(result_headers[":status"] or result_headers[":Status"] or "500")
  local verdict = result_headers["x-amastan-phish-verdict"] or ""
  if status ~= "200" or verdict ~= "warn" or result_body == nil or #result_body == 0 then
    return
  end
  request_handle:respond(
    {
      [":status"] = "200",
      ["content-type"] = "text/html; charset=utf-8",
      ["cache-control"] = "no-store",
      ["x-amastan-phish-verdict"] = "warn",
      ["x-amastan-phish-mode"] = "warn_only",
    },
    result_body
  )
end

function envoy_on_response(response_handle)
end
