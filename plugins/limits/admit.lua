-- Prefixed with window.lua. Returns {0, '', 0, counter expiries, window starts} on admission,
-- or {scope index, limit, ms to wait, window index or 0} on refusal, before changing anything.
-- A request whose end mark is set was rolled back before this call ran: {-1, 'ended', 0, 0}.
if redis.call('EXISTS', endKey) == 1 then return {-1, 'ended', 0, 0} end
for j, w in ipairs(wins) do
  local r, k, u = counters(w)
  local limit
  if w.usd > 0 and u >= w.usd then limit = 'budget_exceeded'
  elseif w.req > 0 and r >= w.req then limit = 'requests'
  elseif w.tok > 0 and (k >= w.tok or (k > 0 and k + math.min(estimate, w.tok) > w.tok)) then limit = 'tokens' end
  if limit then return {w.scope, limit, w.stop - now, j} end
end
local expires = (math.floor((now + 1) / length) + 1) * length - 1
for i = 1, n do
  local rpm, tpm, cap = scope(i)
  local c = redis.call('HMGET', KEYS[i], 'requests', 'tokens')
  local used = tonumber(c[2]) or 0
  local limit
  if rpm > 0 and (tonumber(c[1]) or 0) >= rpm then limit = 'requests'
  elseif tpm > 0 and (used >= tpm or (used > 0 and used + math.min(estimate, tpm) > tpm)) then limit = 'tokens' end
  if limit then return {i, limit, redis.call('PEXPIRETIME', KEYS[i]) + 1 - now, 0} end
  if cap > 0 then
    redis.call('ZREMRANGEBYSCORE', KEYS[n + i], '-inf', now)
    if redis.call('ZCARD', KEYS[n + i]) >= cap then return {i, 'in_flight', 1000, 0} end
  end
end
local ttl = tonumber(ARGV[2])
local held, starts = {}, {}
for i = 1, n do
  local rpm, tpm, cap = scope(i)
  held[i] = 0
  if rpm > 0 or tpm > 0 then
    redis.call('HINCRBY', KEYS[i], 'requests', 1)
    if tpm > 0 and estimate > 0 then redis.call('HINCRBY', KEYS[i], 'tokens', math.min(estimate, tpm)) end
    redis.call('PEXPIREAT', KEYS[i], expires, 'NX')
    held[i] = redis.call('PEXPIRETIME', KEYS[i])
  end
  if cap > 0 then
    redis.call('ZADD', KEYS[n + i], now + ttl, ARGV[1])
    -- PEXPIRE GT treats a key with no TTL (PTTL == -1, including a new ZSET) as
    -- infinite and would leave it without an expiry. PTTL < ttl sets an expiry
    -- on those keys and only lengthens a shorter one.
    local cur = redis.call('PTTL', KEYS[n + i])
    if cur < ttl then redis.call('PEXPIRE', KEYS[n + i], ttl) end
  end
end
for j, w in ipairs(wins) do
  starts[j] = w.start
  if w.req > 0 or w.tok > 0 then
    fresh(w)
    redis.call('HINCRBY', w.key, 'requests', 1)
    if w.tok > 0 and estimate > 0 then redis.call('HINCRBY', w.key, 'tokens', math.min(estimate, w.tok)) end
  end
end
-- rollback.lua reads this when the reply is lost and the caller never learns held and starts.
redis.call('SET', admKey, ints({held, starts}), 'PX', ARGV[7])
return {0, '', 0, held, starts}
