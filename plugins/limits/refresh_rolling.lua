-- Renews in-flight leases for rolling or priority scopes, in the ZSET the member
-- was admitted to (reserved vs shared/flat).
-- A member is renewed only while its score is still in the future and the
-- settlement fence (end mark set by finish_rolling.lua / rollback_rolling.lua)
-- is unset. A settled, removed, or expired lease is left alone. Returns how
-- many members were renewed.
-- PEXPIRE GT is not used: it treats a key with no TTL (PTTL == -1, including a
-- newly created ZSET) as infinite and would leave it without an expiry, whereas
-- PTTL < ttl bounds both persistent keys and shorter TTLs.
local n = tonumber(ARGV[6])
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local ttl = tonumber(ARGV[2])
local expiry = now + ttl
if redis.call('EXISTS', KEYS[3 * n + 1]) == 1 then return 0 end
local renewed = 0
for i = 1, n do
  local b = 11 + 11 * (i - 1)
  local cap = tonumber(ARGV[b + 2])
  local tier = tonumber(ARGV[b + 8])
  if cap > 0 then
    local zkey = tier == 1 and KEYS[2 * n + i] or KEYS[n + i]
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
