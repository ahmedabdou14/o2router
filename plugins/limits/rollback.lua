-- Prefixed with window.lua. Undoes what admit.lua counted for a request that a later hash tag
-- group refused or that failed: its slots, and its requests and reserved tokens in the same
-- per-minute windows and budget or quota windows admit counted them in. It reads those windows
-- from admit's record, so it also undoes an admit whose reply was lost, and its end mark makes
-- an admit that has yet to run refuse.
if ended('r') then return 0 end
local rec = unints(redis.call('GET', admKey))
redis.call('DEL', admKey)
local recHeld, recStarts = rec[1] or {}, rec[2] or {}
for i = 1, n do
  local rpm, tpm, cap, held = scope(i)
  held = recHeld[i] or held
  if cap > 0 then redis.call('ZREM', KEYS[n + i], ARGV[1]) end
  if (rpm > 0 or tpm > 0) and held > 0 and redis.call('PEXPIRETIME', KEYS[i]) == held then
    if redis.call('HINCRBY', KEYS[i], 'requests', -1) < 0 then redis.call('HSET', KEYS[i], 'requests', 0) end
    if tpm > 0 and estimate > 0 and redis.call('HINCRBY', KEYS[i], 'tokens', -math.min(estimate, tpm)) < 0 then
      redis.call('HSET', KEYS[i], 'tokens', 0)
    end
  end
end
for j, w in ipairs(wins) do
  local start = recStarts[j] or w.held
  if (w.req > 0 or w.tok > 0) and start == w.start and tonumber(redis.call('HGET', w.key, 'win')) == w.start then
    if redis.call('HINCRBY', w.key, 'requests', -1) < 0 then redis.call('HSET', w.key, 'requests', 0) end
    if w.tok > 0 and estimate > 0 and redis.call('HINCRBY', w.key, 'tokens', -math.min(estimate, w.tok)) < 0 then
      redis.call('HSET', w.key, 'tokens', 0)
    end
  end
end
return 0
