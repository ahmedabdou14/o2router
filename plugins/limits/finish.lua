-- Prefixed with window.lua. Frees the request's slots, reconciles reserved tokens against the
-- tokens used within the same windows, and charges the cost to every budget. Returns
-- {window index, threshold index or 0 for the whole budget, micro-USD used, window start} for
-- each alert crossed for the first time in its window; HSETNX makes that once per window. The end
-- mark keeps those alerts, so a retry after a lost reply returns them again and changes nothing.
if ended('') then return unints(redis.call('GET', endKey)) end
redis.call('DEL', admKey)
local tokens = tonumber(ARGV[2])
local cost = tonumber(ARGV[5])
local expires = (math.floor((now + 1) / length) + 1) * length - 1
for i = 1, n do
  local rpm, tpm, cap, held = scope(i)
  if cap > 0 then redis.call('ZREM', KEYS[n + i], ARGV[1]) end
  if tpm > 0 then
    local add = tokens
    if estimate > 0 and redis.call('PEXPIRETIME', KEYS[i]) == held then
      add = tokens - math.min(estimate, tpm)
    end
    if add > 0 then
      redis.call('HINCRBY', KEYS[i], 'tokens', add)
      redis.call('PEXPIREAT', KEYS[i], expires, 'NX')
    elseif add < 0 and redis.call('HINCRBY', KEYS[i], 'tokens', add) < 0 then
      redis.call('HSET', KEYS[i], 'tokens', 0)
    end
  end
end
local fired = {}
for j, w in ipairs(wins) do
  local charge = w.usd > 0 and cost > 0
  if w.tok > 0 or charge then
    fresh(w)
    if w.tok > 0 then
      local add = tokens
      if estimate > 0 and w.held == w.start then add = tokens - math.min(estimate, w.tok) end
      if add ~= 0 and redis.call('HINCRBY', w.key, 'tokens', add) < 0 then
        redis.call('HSET', w.key, 'tokens', 0)
      end
    end
    if charge then
      local used = redis.call('HINCRBY', w.key, 'micro_usd', cost)
      for k, a in ipairs(w.alerts) do
        if used >= a[1] and redis.call('HSETNX', w.key, 'alert:' .. a[2], 1) == 1 then
          fired[#fired + 1] = {j, k, used, w.start}
        end
      end
      if used >= w.usd and redis.call('HSETNX', w.key, 'alert:exceeded', 1) == 1 then
        fired[#fired + 1] = {j, 0, used, w.start}
      end
    end
  end
end
if #fired > 0 then redis.call('SET', endKey, ints(fired), 'XX', 'PX', ARGV[7]) end
return fired
