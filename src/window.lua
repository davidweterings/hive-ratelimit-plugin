-- Each bucket has an expiry index and a hash of weights grouped by ms.
-- Use the server clock, so replicas of the router agree on window edges.
local time = redis.call('TIME')
local now = time[1] * 1000 + math.floor(time[2] / 1000)
local tick = tostring(now)
for i = 1, #KEYS / 2 do
    local events, counts = KEYS[2*i-1], KEYS[2*i]
    local cost, limit = tonumber(ARGV[3*i-2]), tonumber(ARGV[3*i-1])
    local total = tonumber(redis.call('HGET', counts, 'total') or '0')
    for _, old in ipairs(redis.call('ZRANGEBYSCORE', events, '-inf', now)) do
        total = total - tonumber(redis.call('HGET', counts, old))
        redis.call('HDEL', counts, old)
    end
    redis.call('ZREMRANGEBYSCORE', events, '-inf', now)
    if total > 0 then redis.call('HSET', counts, 'total', total) else redis.call('DEL', counts) end
    if total + cost > limit then return i end
end

-- Commit only if every bucket has room.
for i = 1, #KEYS / 2 do
    local events, counts = KEYS[2*i-1], KEYS[2*i]
    local cost, window = ARGV[3*i-2], tonumber(ARGV[3*i])
    redis.call('ZADD', events, now + window, tick)
    redis.call('HINCRBY', counts, tick, cost)
    redis.call('HINCRBY', counts, 'total', cost)
    redis.call('PEXPIRE', events, window)
    redis.call('PEXPIRE', counts, window)
end
return 0
