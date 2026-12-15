-- KEYS[1] indexes the caller's live buckets by expiry. Each bucket then has an
-- expiry index and a hash of weights by slot. ARGV[1] caps the caller's live
-- buckets, then each bucket has a cost, limit and window in ms.
-- Charges are grouped into slots of 1/64 of their window, which bounds the
-- state per bucket. A charge counts until its slot's end plus the window.
-- Use the server clock, so replicas of the router agree on window edges.
-- Returns {status, now, free}: status 0 admits, i > 0 means bucket i is over
-- its limit, -1 that the caller holds too many buckets. When bucket i is
-- full, free is when its oldest slot expires and any quota can return.
local time = redis.call('TIME')
local now = time[1] * 1000 + math.floor(time[2] / 1000)
local live, cap = KEYS[1], tonumber(ARGV[1])
local buckets = (#KEYS - 1) / 2
local fresh = 0
for i = 1, buckets do
    local events, counts = KEYS[2*i], KEYS[2*i+1]
    local cost, limit = tonumber(ARGV[3*i-1]), tonumber(ARGV[3*i])
    -- Eviction can remove one key of a pair. Start that bucket afresh rather
    -- than fail or overcount until the survivor expires.
    if redis.call('EXISTS', events) ~= redis.call('EXISTS', counts) then
        redis.call('DEL', events, counts)
    end
    local total = tonumber(redis.call('HGET', counts, 'total') or '0')
    for _, old in ipairs(redis.call('ZRANGEBYSCORE', events, '-inf', now)) do
        total = total - tonumber(redis.call('HGET', counts, old) or '0')
        redis.call('HDEL', counts, old)
    end
    redis.call('ZREMRANGEBYSCORE', events, '-inf', now)
    if total > 0 then redis.call('HSET', counts, 'total', total) else redis.call('DEL', counts) end
    if total + cost > limit then
        local free = 0
        if total >= limit then
            local oldest = redis.call('ZRANGE', events, 0, 0, 'WITHSCORES')
            if oldest[2] then free = tonumber(oldest[2]) end
        end
        return {i, now, free}
    end
    if total <= 0 and not redis.call('ZSCORE', live, events) then fresh = fresh + 1 end
end

redis.call('ZREMRANGEBYSCORE', live, '-inf', now)
if redis.call('ZCARD', live) + fresh > cap then return {-1, now, 0} end

-- Commit only if every bucket has room.
local longest = 0
for i = 1, buckets do
    local events, counts = KEYS[2*i], KEYS[2*i+1]
    local cost, window = ARGV[3*i-1], tonumber(ARGV[3*i+1])
    local size = math.max(1, math.floor(window / 64))
    local start = math.floor(now / size) * size
    local expiry = start + size + window
    local tick = tostring(start)
    redis.call('ZADD', events, expiry, tick)
    redis.call('HINCRBY', counts, tick, cost)
    redis.call('HINCRBY', counts, 'total', cost)
    redis.call('PEXPIRE', events, expiry - now)
    redis.call('PEXPIRE', counts, expiry - now)
    redis.call('ZADD', live, expiry, events)
    if expiry - now > longest then longest = expiry - now end
end
if redis.call('PTTL', live) < longest then redis.call('PEXPIRE', live, longest) end
return {0, now, 0}
