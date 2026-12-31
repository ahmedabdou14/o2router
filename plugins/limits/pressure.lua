-- Shared per-(provider, model) AIMD adaptive pressure controller.
-- Matches pressure.go integer-thousandths math (1000 = full headroom).
-- KEYS[1]: inland:pressure:{<provider>:<model>}
-- ARGV: halve (0|1), floor, step, cool_ms, every_ms, ttl_ms, now_ms (0 = Valkey TIME)
local now = tonumber(ARGV[7])
if not now or now <= 0 then
  local t = redis.call('TIME')
  now = t[1] * 1000 + math.floor(t[2] / 1000)
end
local halve = tonumber(ARGV[1])
local floor = math.min(math.max(tonumber(ARGV[2]), 1), 999)
local step = tonumber(ARGV[3])
local cool_ms = tonumber(ARGV[4])
local every_ms = tonumber(ARGV[5])
local ttl_ms = tonumber(ARGV[6])

local function recover(milli, updated)
  if milli >= 1000 or every_ms <= 0 or step <= 0 or updated <= 0 or now <= updated then
    return milli, updated
  end
  local steps = math.floor((now - updated) / every_ms)
  if steps <= 0 then return milli, updated end
  milli = math.min(1000, milli + steps * step)
  return milli, updated + steps * every_ms
end

local f = redis.call('HMGET', KEYS[1], 'milli', 'updated', 'cool', 'hits')
local exists = f[1] ~= false
local milli = tonumber(f[1]) or 1000
local updated = tonumber(f[2]) or 0
local cool = tonumber(f[3]) or 0
local hits = tonumber(f[4]) or 0

if halve == 1 then
  if not (milli < 1000 and now < cool) then
    milli = recover(milli, updated)
    milli = math.max(math.floor(milli / 2), floor)
    updated = now
    cool = now + cool_ms
  end
  hits = hits + 1
  redis.call('HSET', KEYS[1], 'milli', milli, 'updated', updated, 'cool', cool, 'hits', hits)
  redis.call('PEXPIRE', KEYS[1], ttl_ms)
  return {milli, updated, cool, hits}
end

if not exists then
  return {1000, 0, 0, 0}
end
local next_milli, next_updated = recover(milli, updated)
if next_milli ~= milli or next_updated ~= updated then
  milli, updated = next_milli, next_updated
  redis.call('HSET', KEYS[1], 'milli', milli, 'updated', updated)
  redis.call('PEXPIRE', KEYS[1], ttl_ms)
end
return {milli, updated, cool, hits}
