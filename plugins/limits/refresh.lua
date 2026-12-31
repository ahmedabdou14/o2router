-- KEYS and ARGV as for window.lua, without windows; only the slot id, the lease in ms,
-- the number of scopes and each scope's in-flight cap are read.
-- Renews a member only while its score is still in the future and the settlement
-- fence (end mark set by finish.lua / rollback.lua) is unset. A settled, removed,
-- or expired lease is left alone. Returns how many members were renewed.
-- PEXPIRE GT is not used: it treats a key with no TTL (PTTL == -1, including a
-- newly created ZSET) as infinite and would leave it without an expiry, whereas
-- PTTL < ttl bounds both persistent keys and shorter TTLs.
local n = tonumber(ARGV[6])
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local ttl = tonumber(ARGV[2])
local expiry = now + ttl
if redis.call('EXISTS', KEYS[2 * n + 1]) == 1 then return 0 end
local renewed = 0
for i = 1, n do
  if tonumber(ARGV[6 + 4 * i]) > 0 then
    local zkey = KEYS[n + i]
    local score = tonumber(redis.call('ZSCORE', zkey, ARGV[1]))
    if score and score > now then
      redis.call('ZADD', zkey, 'XX', expiry, ARGV[1])
      if redis.call('PTTL', zkey) < ttl then
        redis.call('PEXPIRE', zkey, ttl)
      end
      renewed = renewed + 1
    end
  end
end
return renewed
