-- KEYS and ARGV as for window.lua, without windows; only the slot id, the lease in ms,
-- the number of scopes and each scope's in-flight cap are read.
-- Plain ZADD restores a slot lost during a restart or brief outage.
local n = tonumber(ARGV[6])
local t = redis.call('TIME')
local now = t[1] * 1000 + math.floor(t[2] / 1000)
local lease = tonumber(ARGV[2])
for i = 1, n do
  if tonumber(ARGV[6 + 4 * i]) > 0 then
    redis.call('ZADD', KEYS[n + i], now + lease, ARGV[1])
    redis.call('PEXPIRE', KEYS[n + i], lease)
  end
end
return 0
