-- Prefixed with rolling_window.lua.
-- Frees in-flight slots, reconciles reserved tokens against actual tokens in the
-- rolling or priority bucket (charging the current bucket if the original rolled
-- out), and charges long-window quotas and budgets. Idempotent via endKey.
if ended('') then return unints(redis.call('GET', endKey)) end
redis.call('DEL', admKey)
local tokens = tonumber(ARGV[2])
local cost = tonumber(ARGV[5])
for i = 1, n do
  local s = rscope(i)
  if s.cap > 0 then
    redis.call('ZREM', KEYS[n + i], ARGV[1])
    redis.call('ZREM', KEYS[2 * n + i], ARGV[1])
  end
  if s.tpm > 0 then
    if rolling == 1 then
      if s.stamp > 0 and now_sec - s.stamp < span_sec then
        add_bucket(KEYS[i], s.stamp, s.tier, 0, tokens - s.tok)
      elseif tokens > 0 then
        add_bucket(KEYS[i], now_sec, s.tier, 0, tokens)
      end
    else
      if s.stamp == now_win then
        add_bucket(KEYS[i], now_win, s.tier, 0, tokens - s.tok)
      elseif tokens > 0 then
        add_bucket(KEYS[i], now_win, s.tier, 0, tokens)
      end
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
