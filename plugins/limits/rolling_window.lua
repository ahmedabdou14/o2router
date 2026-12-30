-- Shared prelude for admit_rolling.lua, finish_rolling.lua, and rollback_rolling.lua.
-- Every key in one call shares one {<scope>:<id>} hash tag, so one call never spans cluster slots.
-- KEYS:
--   1..n:       inland:rlimit:{tag}        (rolling 1s buckets or fixed-window priority hash)
--   n+1..2n:    inland:inflight:{tag}      (flat or shared in-flight lease ZSET)
--   2n+1..3n:   inland:inflight:res:{tag}  (reserved in-flight lease ZSET)
--   3n+1:       inland:end:{tag}:{member}  (idempotent settlement/rollback fence)
--   3n+2:       inland:adm:{tag}:{member}  (admit record for lost-reply rollback)
--   3n+3..end:  inland:window:{tag}:{win}  (long quota and budget window hashes)
-- ARGV:
--   1: member, 2: arg (lease ms on admit, actual tokens on finish), 3: fixed window ms,
--   4: estimate tokens, 5: cost micro-USD, 6: n scopes, 7: endTTL ms,
--   8: rolling (0|1), 9: span_sec, 10: burst_sec,
--   11..11+11n-1: per scope (rpm, tpm, cap, has_prio, protected, floor_pct, shed_above,
--                            held_stamp, held_tier, held_req, held_tok),
--   11+11n..end:  long-window specs (same layout as window.lua).
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local now_sec = tonumber(t[1])
local length = tonumber(ARGV[3])
local estimate = tonumber(ARGV[4])
local n = tonumber(ARGV[6])
local rolling = tonumber(ARGV[8])
local span_sec = tonumber(ARGV[9])
local burst_sec = tonumber(ARGV[10])
local now_win = length > 0 and math.floor(now / length) or 0
local day = 86400000

local function rscope(i)
  local b = 11 + 11 * (i - 1)
  return {
    rpm = tonumber(ARGV[b]),
    tpm = tonumber(ARGV[b + 1]),
    cap = tonumber(ARGV[b + 2]),
    has_prio = tonumber(ARGV[b + 3]) == 1,
    protected = tonumber(ARGV[b + 4]) == 1,
    floor_pct = tonumber(ARGV[b + 5]),
    shed_above = tonumber(ARGV[b + 6]) or 0,
    stamp = tonumber(ARGV[b + 7]),
    tier = tonumber(ARGV[b + 8]),
    req = tonumber(ARGV[b + 9]),
    tok = tonumber(ARGV[b + 10]),
  }
end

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
local c = 11 + 11 * n
local endKey, admKey = KEYS[3 * n + 1], KEYS[3 * n + 2]
for j = 1, #KEYS - 3 * n - 2 do
  local w = {key = KEYS[3 * n + 2 + j], scope = tonumber(ARGV[c]), req = tonumber(ARGV[c + 2]),
    tok = tonumber(ARGV[c + 3]), usd = tonumber(ARGV[c + 4]), held = tonumber(ARGV[c + 5]), alerts = {}}
  w.start, w.stop = bounds(tonumber(ARGV[c + 1]))
  local na = tonumber(ARGV[c + 6])
  for k = 1, na do w.alerts[k] = {tonumber(ARGV[c + 5 + 2 * k]), ARGV[c + 6 + 2 * k]} end
  c = c + 7 + 2 * na
  wins[j] = w
end

local function counters(w)
  local f = redis.call('HMGET', w.key, 'win', 'requests', 'tokens', 'micro_usd')
  if tonumber(f[1]) ~= w.start then return 0, 0, 0 end
  return tonumber(f[2]) or 0, tonumber(f[3]) or 0, tonumber(f[4]) or 0
end

local function fresh(w)
  if tonumber(redis.call('HGET', w.key, 'win')) ~= w.start then
    redis.call('DEL', w.key)
    redis.call('HSET', w.key, 'win', w.start)
  end
  redis.call('PEXPIREAT', w.key, w.stop)
end

local function ended(v)
  return not redis.call('SET', endKey, v, 'NX', 'PX', ARGV[7])
end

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

local function parse_slot(raw)
  if not raw or raw == false then return 0, 0, 0, 0, 0, 0 end
  local vals = {}
  for x in string.gmatch(raw, '%-?%d+') do vals[#vals + 1] = tonumber(x) end
  return vals[1] or 0, vals[2] or 0, vals[3] or 0, vals[4] or 0, vals[5] or 0, vals[6] or 0
end

local function bucket_field(stamp)
  if rolling == 1 then return 's:' .. tostring(stamp) end
  return 'w:' .. tostring(stamp)
end

local function add_bucket(key, stamp, tier, dreq, dtok)
  if dreq == 0 and dtok == 0 then return end
  local field = bucket_field(stamp)
  local fr, ft, rr, rt, sr, st = parse_slot(redis.call('HGET', key, field))
  if tier == 1 then
    rr = math.max(rr + dreq, 0)
    rt = math.max(rt + dtok, 0)
  elseif tier == 2 then
    sr = math.max(sr + dreq, 0)
    st = math.max(st + dtok, 0)
  else
    fr = math.max(fr + dreq, 0)
    ft = math.max(ft + dtok, 0)
  end
  if fr + ft + rr + rt + sr + st == 0 then
    redis.call('HDEL', key, field)
    return
  end
  redis.call('HSET', key, field, string.format('%d,%d,%d,%d,%d,%d', fr, ft, rr, rt, sr, st))
  if rolling == 1 then
    redis.call('PEXPIRE', key, (span_sec + 5) * 1000)
  else
    redis.call('PEXPIREAT', key, (now_win + 1) * length + 1000)
  end
end
