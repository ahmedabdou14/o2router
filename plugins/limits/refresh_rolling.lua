-- Renews in-flight leases for rolling or priority scopes, placing each member
-- back into its admitted ZSET (reserved vs shared/flat) so a restart restores
-- the same tier slot.
local n = tonumber(ARGV[6])
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local lease = tonumber(ARGV[2])
for i = 1, n do
  local b = 11 + 11 * (i - 1)
  local cap = tonumber(ARGV[b + 2])
  local tier = tonumber(ARGV[b + 8])
  if cap > 0 then
    local zkey = tier == 1 and KEYS[2 * n + i] or KEYS[n + i]
    redis.call('ZADD', zkey, now + lease, ARGV[1])
    redis.call('PEXPIRE', zkey, lease)
  end
end
return 0
