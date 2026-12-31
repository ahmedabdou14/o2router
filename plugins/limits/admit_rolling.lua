-- Prefixed with rolling_window.lua.
-- Returns {0, '', 0, stamps, starts, tiers, reqs, toks, util_micro} on admission,
-- or {scope_idx, limit_kind, wait_ms, win_idx, util_micro} on refusal, before mutating state.
-- If endKey already exists, returns {-1, 'ended', 0, 0, 0}.
if redis.call('EXISTS', endKey) == 1 then return {-1, 'ended', 0, 0, 0} end

for j, w in ipairs(wins) do
  local r, k, u = counters(w)
  local limit
  if w.usd > 0 and u >= w.usd then limit = 'budget_exceeded'
  elseif w.req > 0 and r >= w.req then limit = 'requests'
  elseif w.tok > 0 and (k >= w.tok or (k > 0 and k + math.min(estimate, w.tok) > w.tok)) then limit = 'tokens' end
  if limit then return {w.scope, limit, w.stop - now, j, 0} end
end

local function burst_ceiling(rpm)
  if rolling == 0 or rpm <= 0 or span_sec <= 0 or burst_sec <= 0 or burst_sec >= span_sec then return 0 end
  local v = math.floor(rpm * burst_sec / span_sec)
  if v < 1 then return 1 end
  return v
end

local function split_cap(ceiling, pct)
  if ceiling <= 0 then return 0, 0 end
  if pct <= 0 then return 0, ceiling end
  if pct > 90 then pct = 90 end
  local res = math.floor((ceiling * pct + 99) / 100)
  if res < 1 then res = 1 end
  if res >= ceiling then
    if ceiling == 1 then return 1, 0 end
    res = ceiling - 1
  end
  return res, ceiling - res
end

local function over_tokens(used, limit, est)
  if limit <= 0 then return false end
  local share = math.min(math.max(est, 0), limit)
  return used >= limit or (used > 0 and used + share > limit)
end

local function fill_ratio(used, ceiling)
  if ceiling <= 0 or used <= 0 then return 0 end
  return used / ceiling
end

local function read_usage(key)
  local u = {fr = 0, ft = 0, rr = 0, rt = 0, sr = 0, st = 0, bf = 0, br = 0, bs = 0}
  local raw = redis.call('HGETALL', key)
  if rolling == 1 then
    local oldest, oldest_b = -1, -1
    for idx = 1, #raw, 2 do
      local field = raw[idx]
      local sec = tonumber(string.sub(field, 3))
      if not sec or string.sub(field, 1, 2) ~= 's:' or now_sec - sec >= span_sec then
        redis.call('HDEL', key, field)
      else
        local age = now_sec - sec
        if age >= 0 then
          local fr, ft, rr, rt, sr, st = parse_slot(raw[idx + 1])
          if fr + ft + rr + rt + sr + st > 0 then
            u.fr, u.ft = u.fr + fr, u.ft + ft
            u.rr, u.rt = u.rr + rr, u.rt + rt
            u.sr, u.st = u.sr + sr, u.st + st
            if age > oldest then oldest = age end
            if burst_sec > 0 and age < burst_sec then
              u.bf, u.br, u.bs = u.bf + fr, u.br + rr, u.bs + sr
              if age > oldest_b then oldest_b = age end
            end
          end
        end
      end
    end
    local mw = oldest >= 0 and math.max(span_sec - oldest, 1) * 1000 or 1000
    local bw = (burst_sec > 0 and oldest_b >= 0) and math.max(burst_sec - oldest_b, 1) * 1000 or 1000
    return u, mw, bw
  end
  local want = 'w:' .. tostring(now_win)
  for idx = 1, #raw, 2 do
    local field = raw[idx]
    if field ~= want then
      redis.call('HDEL', key, field)
    else
      u.fr, u.ft, u.rr, u.rt, u.sr, u.st = parse_slot(raw[idx + 1])
    end
  end
  local mw = length > 0 and math.max((now_win + 1) * length - now, 1000) or 1000
  return u, mw, 1000
end

local function bucket_refusal(s, req, tok, inflight, burst, cap_req, cap_tok, cap_in, cap_burst, burst_on, mw, bw)
  if s.rpm > 0 and (cap_req <= 0 or req >= cap_req) then return 'requests', mw end
  if burst_on > 0 and (cap_burst <= 0 or burst >= cap_burst) then return 'requests', bw end
  if s.tpm > 0 and (cap_tok <= 0 or over_tokens(tok, cap_tok, estimate)) then return 'tokens', mw end
  if s.cap > 0 and (cap_in <= 0 or inflight >= cap_in) then return 'in_flight', 1000 end
  return nil, 0
end

local function token_add(tpm, ceiling)
  if tpm <= 0 or estimate <= 0 or ceiling <= 0 then return 0 end
  return math.min(estimate, ceiling)
end

local function req_add(s)
  if s.rpm > 0 or s.tpm > 0 then return 1 end
  return 0
end

local plans = {}
local max_util = 0
for i = 1, n do
  local s = rscope(i)
  local u, mw, bw = read_usage(KEYS[i])
  local f_main, f_res = 0, 0
  if s.cap > 0 then
    redis.call('ZREMRANGEBYSCORE', KEYS[n + i], '-inf', now)
    f_main = redis.call('ZCARD', KEYS[n + i])
    if s.has_prio then
      redis.call('ZREMRANGEBYSCORE', KEYS[2 * n + i], '-inf', now)
      f_res = redis.call('ZCARD', KEYS[2 * n + i])
    end
  end
  local blim = burst_ceiling(s.rpm)
  if not s.has_prio then
    local util = math.max(
      fill_ratio(u.fr, s.rpm),
      fill_ratio(u.bf, blim),
      fill_ratio(u.ft, s.tpm),
      fill_ratio(f_main, s.cap)
    )
    if util > max_util then max_util = util end
    local ref, wait = bucket_refusal(s, u.fr, u.ft, f_main, u.bf, s.rpm, s.tpm, s.cap, blim, blim, mw, bw)
    if ref then return {i, ref, wait, 0, math.floor(max_util * 1000000 + 0.5)} end
    plans[i] = {tier = 0, req = req_add(s), tok = token_add(s.tpm, s.tpm), cap = s.cap}
  else
    local tot_req, tot_tok = u.rr + u.sr, u.rt + u.st
    local tot_flight, tot_burst = f_res + f_main, u.br + u.bs
    local res_req, shr_req = split_cap(s.rpm, s.floor_pct)
    local res_tok, shr_tok = split_cap(s.tpm, s.floor_pct)
    local res_in, shr_in = split_cap(s.cap, s.floor_pct)
    local res_b, shr_b = split_cap(blim, s.floor_pct)
    local util = math.max(
      fill_ratio(tot_req, s.rpm),
      fill_ratio(tot_burst, blim),
      fill_ratio(tot_tok, s.tpm),
      fill_ratio(tot_flight, s.cap),
      fill_ratio(u.sr, shr_req),
      fill_ratio(u.bs, shr_b),
      fill_ratio(u.st, shr_tok),
      fill_ratio(f_main, shr_in)
    )
    if util > max_util then max_util = util end
    local um = math.floor(max_util * 1000000 + 0.5)
    if not s.protected and s.shed_above > 0 and util > s.shed_above then
      return {i, 'priority', mw, 0, um}
    end
    local ref, wait = bucket_refusal(s, tot_req, tot_tok, tot_flight, tot_burst, s.rpm, s.tpm, s.cap, blim, blim, mw, bw)
    if ref then return {i, ref, wait, 0, um} end
    if s.protected then
      local rref = bucket_refusal(s, u.rr, u.rt, f_res, u.br, res_req, res_tok, res_in, res_b, blim, mw, bw)
      if not rref then
        plans[i] = {tier = 1, req = req_add(s), tok = token_add(s.tpm, res_tok), cap = s.cap}
      else
        if s.rpm > 0 and (shr_req <= 0 or u.sr >= shr_req) then return {i, 'requests', mw, 0, um} end
        if s.tpm > 0 and (shr_tok <= 0 or over_tokens(u.st, shr_tok, estimate)) then return {i, 'tokens', mw, 0, um} end
        plans[i] = {tier = 2, req = req_add(s), tok = token_add(s.tpm, shr_tok), cap = s.cap}
      end
    else
      local sref, swait = bucket_refusal(s, u.sr, u.st, f_main, u.bs, shr_req, shr_tok, shr_in, shr_b, blim, mw, bw)
      if sref then return {i, sref, swait, 0, um} end
      plans[i] = {tier = 2, req = req_add(s), tok = token_add(s.tpm, shr_tok), cap = s.cap}
    end
  end
end

local ttl = tonumber(ARGV[2])
local stamp = rolling == 1 and now_sec or now_win
local stamps, starts, tiers, reqs, toks = {}, {}, {}, {}, {}
for i = 1, n do
  local p = plans[i]
  stamps[i], tiers[i], reqs[i], toks[i] = stamp, p.tier, p.req, p.tok
  if p.req > 0 or p.tok > 0 then
    add_bucket(KEYS[i], stamp, p.tier, p.req, p.tok)
  end
  if p.cap > 0 then
    local zkey = p.tier == 1 and KEYS[2 * n + i] or KEYS[n + i]
    redis.call('ZADD', zkey, now + ttl, ARGV[1])
    -- PEXPIRE GT treats a key with no TTL (PTTL == -1, including a new ZSET) as
    -- infinite and would leave it without an expiry. PTTL < ttl sets an expiry
    -- on those keys and only lengthens a shorter one.
    local cur = redis.call('PTTL', zkey)
    if cur < ttl then redis.call('PEXPIRE', zkey, ttl) end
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
redis.call('SET', admKey, ints({stamps, tiers, reqs, toks, starts}), 'PX', ARGV[7])
return {0, '', 0, stamps, starts, tiers, reqs, toks, math.floor(max_util * 1000000 + 0.5)}
