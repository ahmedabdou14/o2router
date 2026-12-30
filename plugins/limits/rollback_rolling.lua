-- Prefixed with rolling_window.lua.
-- Undoes an admission from admit_rolling.lua (used on multi-group refusal, lost
-- reply recovery, or explicit Release). Returns 1 if it rolled back, 0 if already ended.
if ended('r') then return 0 end
local rec = unints(redis.call('GET', admKey))
redis.call('DEL', admKey)
local recStamps = rec[1] or {}
local recTiers = rec[2] or {}
local recReqs = rec[3] or {}
local recToks = rec[4] or {}
local recStarts = rec[5] or {}
for i = 1, n do
  local s = rscope(i)
  local stamp = recStamps[i] or s.stamp
  local tier = recTiers[i] or s.tier
  local req = recReqs[i] or s.req
  local tok = recToks[i] or s.tok
  if s.cap > 0 then
    redis.call('ZREM', KEYS[n + i], ARGV[1])
    redis.call('ZREM', KEYS[2 * n + i], ARGV[1])
  end
  if req > 0 or tok > 0 then
    if rolling == 1 then
      if stamp > 0 and now_sec - stamp < span_sec then
        add_bucket(KEYS[i], stamp, tier, -req, -tok)
      end
    else
      if stamp == now_win then
        add_bucket(KEYS[i], now_win, tier, -req, -tok)
      end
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
return 1
