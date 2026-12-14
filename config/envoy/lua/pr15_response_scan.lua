-- PR15 response-body file scan interceptor (ext_proc-shaped).
-- Facade: Envoy Lua → sidecar POST /scan/file → clamd. Never Wasm→clamd.
-- HTML/JS/CSS/JSON/image/font: never buffer, never POST to /scan/file.
-- Upload/request body: not handled here (HOLD).
-- Placeholders filled by scripts/runtime/render-envoy-configs.py (appliance) or
-- apply-pr15-extproc.sh (lab): enabled flag, classify JWT, max bytes. Block vs
-- detect-only follows the sidecar's runtime mode in each scan answer.

local FF_ENABLED = __PR15_ENABLED__
local BEARER = "__PR15_BEARER__"
local MAX_BYTES = __PR15_MAX_BYTES__
-- F-028: at most N concurrent buffered scans (N ≈ Envoy mem / (2 × cap)).
local MAX_INFLIGHT = __PR15_MAX_INFLIGHT__
local inflight = 0

local function lower(s)
  if s == nil then return "" end
  return string.lower(s)
end

local function norm_ct(ct)
  ct = lower(ct)
  local semi = string.find(ct, ";", 1, true)
  if semi then
    ct = string.sub(ct, 1, semi - 1)
  end
  return (ct:gsub("^%s+", ""):gsub("%s+$", ""))
end

local function is_skip(ct)
  ct = norm_ct(ct)
  if ct == "" then return false end
  if ct == "text/html" or ct == "text/css" or ct == "text/plain"
      or ct == "application/javascript" or ct == "text/javascript"
      or ct == "application/json" or ct == "application/xml" or ct == "text/xml" then
    return true
  end
  if string.sub(ct, 1, 5) == "text/" then return true end
  if string.sub(ct, 1, 6) == "image/" then return true end
  if string.sub(ct, 1, 5) == "font/" then return true end
  if string.sub(ct, 1, 6) == "audio/" then return true end
  if string.sub(ct, 1, 6) == "video/" then return true end
  return false
end

local function is_allow(ct, cd)
  ct = norm_ct(ct)
  cd = lower(cd)
  local attachment = string.find(cd, "attachment", 1, true) ~= nil
  if is_skip(ct) then return false end
  -- No Content-Type at all: scan (rc17: eicar.com is served untyped).
  if ct == "" then return true end
  if ct == "application/octet-stream" or ct == "application/pdf"
      or ct == "application/zip" or ct == "application/x-tar"
      or ct == "application/x-msdownload" or ct == "application/x-executable"
      or ct == "application/vnd.ms-office" or ct == "application/msword"
      or ct == "application/vnd.ms-excel" or ct == "application/vnd.ms-powerpoint" then
    return true
  end
  if string.sub(ct, 1, 32) == "application/vnd.openxmlformats-" then
    return true
  end
  if attachment and (ct == "" or not is_skip(ct)) then
    return true
  end
  return false
end

function envoy_on_request(request_handle)
  -- Request body scanning is HOLD — do nothing (no buffer).
  -- A CONNECT tunnel's 200 has no Content-Type; buffering it would hold the
  -- tunnel open and the TLS handshake inside it never arrives (rc18 e2e).
  if request_handle:headers():get(":method") == "CONNECT" then
    request_handle:streamInfo():dynamicMetadata():set("amastan.scan", "skip", "connect")
  end
end

function envoy_on_response(response_handle)
  if not FF_ENABLED then
    return
  end
  local meta = response_handle:streamInfo():dynamicMetadata():get("amastan.scan")
  if meta ~= nil and meta["skip"] ~= nil then
    return
  end
  local headers = response_handle:headers()
  -- Only a complete 200 is a download to scan (no 206 ranges, 304, 101 upgrades).
  if headers:get(":status") ~= "200" then
    return
  end
  local ct = headers:get("content-type") or ""
  local cd = headers:get("content-disposition") or ""
  if is_skip(ct) then
    return
  end
  if not is_allow(ct, cd) then
    return
  end

  -- Refuse to buffer before we know the body fits the pack cap / concurrent budget (F-028).
  local cl = headers:get("content-length")
  if cl ~= nil then
    local n = tonumber(cl)
    if n ~= nil and n > MAX_BYTES then
      headers:add("x-amastan-scan-result", "not-scanned-too-large")
      response_handle:streamInfo():dynamicMetadata():set(
        "amastan.scan", "result", "not scanned: too large"
      )
      return
    end
  end
  if inflight >= MAX_INFLIGHT then
    headers:add("x-amastan-scan-result", "not-scanned-busy")
    return
  end

  -- Buffer body only for allowlisted download MIME / attachment.
  local body_buf = response_handle:body()
  if body_buf == nil then
    return
  end
  local len = body_buf:length()
  if len == 0 then
    return
  end
  if len > MAX_BYTES then
    -- F-028: oversize — pass through (fail-open) and mark for Activity ("not scanned: too large").
    local h = response_handle:headers()
    h:add("x-amastan-scan-result", "not-scanned-too-large")
    response_handle:streamInfo():dynamicMetadata():set(
      "amastan.scan", "result", "not scanned: too large"
    )
    return
  end
  local bytes = body_buf:getBytes(0, len)

  local req_headers = {
    [":method"] = "POST",
    [":path"] = "/scan/file",
    [":authority"] = "sidecar",
    ["authorization"] = "Bearer " .. BEARER,
    ["content-type"] = "application/octet-stream",
    ["x-amastan-content-type"] = ct,
    ["x-amastan-content-disposition"] = cd,
    ["x-amastan-scan-source"] = "ext_proc",
    ["x-amastan-scan-direction"] = "response",
  }
  -- Header and body handles taken before body() or httpCall() are out of scope after
  -- those yield ("object used outside of proper scope"): use the copies taken above.
  local fname = string.match(cd, '[Ff]ilename%*?=%s*"?([^";]+)"?')
  if fname then
    req_headers["x-amastan-filename"] = fname
  end

  inflight = inflight + 1
  local ok, result_headers, result_body = pcall(function()
    return response_handle:httpCall("sidecar_cluster", req_headers, bytes, 30000)
  end)
  inflight = inflight - 1
  if not ok or result_headers == nil then
    -- Fail-open: keep original body
    return
  end

  local status = result_headers[":status"] or result_headers[":Status"] or "500"
  local verdict = "skipped"
  if result_body and #result_body > 0 then
    local v = string.match(result_body, '"verdict"%s*:%s*"([^"]+)"')
    if v then verdict = v end
  end

  -- Block only when the sidecar says so: verdict "infected" in mode "block" (the admin's
  -- runtime setting). Detect-only and every error keep the original body (fail-open).
  local mode = "detect_only"
  if result_body and #result_body > 0 then
    local m = string.match(result_body, '"mode"%s*:%s*"([^"]+)"')
    if m then mode = m end
  end
  if mode == "block" and verdict == "infected" then
    local h = response_handle:headers()
    h:replace(":status", "403")
    h:replace("content-type", "text/plain; charset=utf-8")
    h:remove("content-length")
    response_handle:body():setBytes("Amastan: download blocked (malware signature). Not a laptop AV substitute.\n")
  end
end
