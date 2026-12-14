-- R28-C CASB block_download response hook (facade).
-- Envoy Lua → sidecar POST /api/v1/policy/casb with content_disposition.
-- Reuses the PR15 response-phase pattern (attachment detection).
-- Not full SaaS API CASB. Not content inspection. Not vendor API.
-- Placeholders replaced by apply-road28-ff11 when wired:
--   __R28_CASB_ENABLED__ -> true|false
--   __R28_CASB_BEARER__  -> classify/admin JWT

local FF_ENABLED = __R28_CASB_ENABLED__
local BEARER = "__R28_CASB_BEARER__"

local function lower(s)
  if s == nil then return "" end
  return string.lower(s)
end

function envoy_on_request(request_handle)
  -- request body upload path is HOLD — no buffer here
end

function envoy_on_response(response_handle)
  if not FF_ENABLED then
    return
  end
  local headers = response_handle:headers()
  local cd = lower(headers:get("content-disposition") or "")
  if string.find(cd, "attachment", 1, true) == nil then
    return
  end
  local host = headers:get(":authority") or headers:get("host") or ""
  local path = headers:get(":path") or "/"
  -- Facade call (best-effort). On block verdict, replace body with honesty page.
  local req_headers = {
    [":method"] = "POST",
    [":path"] = "/api/v1/policy/casb",
    [":authority"] = "sidecar",
    ["content-type"] = "application/json",
    ["authorization"] = "Bearer " .. BEARER,
  }
  local body = string.format(
    '{"host":%q,"path":%q,"method":"GET","content_disposition":%q}',
    host, path, cd
  )
  local ok, resp_headers, resp_body = response_handle:httpCall(
    "sidecar_cluster", req_headers, body, 200
  )
  if not ok or resp_body == nil then
    return -- fail-open
  end
  if string.find(resp_body, '"action"%s*:%s*"block"', 1) ~= nil then
    response_handle:body():setBytes(
      "<html><body><h1>Download blocked</h1>"
        .. "<p>CASB-lite block_download — not full SaaS API CASB.</p></body></html>"
    )
    headers:replace(":status", "403")
    headers:replace("content-type", "text/html; charset=utf-8")
  end
end
