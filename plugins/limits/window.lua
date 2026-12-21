-- The store prefixes admit.lua, finish.lua and rollback.lua with this file, and runs each once
-- per group of scopes sharing a hash tag, so every key of one call is in one cluster slot.
-- KEYS: each scope's per-minute counters, each scope's requests in flight, in the same order,
-- the request's end mark, the record of what admit counted, then one hash per budget or quota
-- window.
-- ARGV: the request's slot id; the slot lifetime in ms (admit) or the tokens used (finish); the
-- per-minute window's length in ms; the tokens admit reserved; the cost in micro-USD (finish);
-- the number of scopes n; the lifetime of the end mark and admit record in ms; then for each scope its requests and tokens per minute, cap on
-- requests in flight (0 for none) and the counter expiry admit returned (0 for none); then for
-- each window its scope's index, its length in ms (0 for the UTC calendar month), its request,
-- token and micro-USD limits (0 for none), the window start admit returned, its number of alert
-- thresholds, and each threshold's micro-USD amount and label.
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local length = tonumber(ARGV[3])
local estimate = tonumber(ARGV[4])
local n = tonumber(ARGV[6])
local day = 86400000

local function scope(i)
  local b = 4 + 4 * i
  return tonumber(ARGV[b]), tonumber(ARGV[b + 1]), tonumber(ARGV[b + 2]), tonumber(ARGV[b + 3])
end

-- Howard Hinnant's civil_from_days and days_from_civil for the first of a month.
local function civil(z)
  z = z + 719468
  local era = math.floor(z / 146097)
  local doe = z - era * 146097
  local yoe = math.floor((doe - math.floor(doe / 1460) + math.floor(doe / 36524) - math.floor(doe / 146096)) / 365)
  local doy = doe - (365 * yoe + math.floor(yoe / 4) - math.floor(yoe / 100))
  local mp = math.floor((5 * doy + 2) / 153)
  local m = mp < 10 and mp + 3 or mp - 9
  local y = yoe + era * 400
  if m <= 2 then y = y + 1 end
  return y, m
end

local function first(y, m)
  if m <= 2 then y = y - 1 end
  local era = math.floor(y / 400)
  local yoe = y - era * 400
  local mp = m > 2 and m - 3 or m + 9
  local doe = yoe * 365 + math.floor(yoe / 4) - math.floor(yoe / 100) + math.floor((153 * mp + 2) / 5)
  return (era * 146097 + doe - 719468) * day
end

local function bounds(code)
  if code > 0 then
    local s = now - now % code
    return s, s + code
  end
  local y, m = civil(math.floor(now / day))
  if m == 12 then return first(y, m), first(y + 1, 1) end
  return first(y, m), first(y, m + 1)
end

local wins = {}
local c = 8 + 4 * n
local endKey, admKey = KEYS[2 * n + 1], KEYS[2 * n + 2]
for j = 1, #KEYS - 2 * n - 2 do
  local w = {key = KEYS[2 * n + 2 + j], scope = tonumber(ARGV[c]), req = tonumber(ARGV[c + 2]),
    tok = tonumber(ARGV[c + 3]), usd = tonumber(ARGV[c + 4]), held = tonumber(ARGV[c + 5]), alerts = {}}
  w.start, w.stop = bounds(tonumber(ARGV[c + 1]))
  local na = tonumber(ARGV[c + 6])
  for k = 1, na do w.alerts[k] = {tonumber(ARGV[c + 5 + 2 * k]), ARGV[c + 6 + 2 * k]} end
  c = c + 7 + 2 * na
  wins[j] = w
end

-- counters returns a window's requests, tokens and micro-USD, all 0 once the window moved on.
local function counters(w)
  local f = redis.call('HMGET', w.key, 'win', 'requests', 'tokens', 'micro_usd')
  if tonumber(f[1]) ~= w.start then return 0, 0, 0 end
  return tonumber(f[2]) or 0, tonumber(f[3]) or 0, tonumber(f[4]) or 0
end

-- fresh starts a window's hash afresh, alerts included, once the window moved on.
local function fresh(w)
  if tonumber(redis.call('HGET', w.key, 'win')) ~= w.start then
    redis.call('DEL', w.key)
    redis.call('HSET', w.key, 'win', w.start)
  end
  redis.call('PEXPIREAT', w.key, w.stop)
end

-- ended sets the request's end mark to v and reports whether it was already set, so a finish or
-- rollback retried after a lost reply changes nothing the first call already changed, and an
-- admit delayed past its rollback changes nothing at all.
local function ended(v)
  return not redis.call('SET', endKey, v, 'NX', 'PX', ARGV[7])
end

-- ints encodes a list of integers, and lists of them, as text that unints reads back.
local function ints(xs)
  local out = {}
  for i, x in ipairs(xs) do
    if type(x) == 'table' then out[i] = ints(x) else out[i] = string.format('%d', x) end
  end
  return table.concat(out, type(xs[1]) == 'table' and ';' or ',')
end

local function unints(s)
  local out = {}
  for row in string.gmatch(s or '', '[^;]+') do
    local f = {}
    for x in string.gmatch(row, '%-?%d+') do f[#f + 1] = tonumber(x) end
    out[#out + 1] = f
  end
  return out
end
