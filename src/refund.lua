-- Give back charges made at server time ARGV[1], after a successful
-- execution. KEYS match the check script; each bucket then has a cost and
-- window in ms. A slot that already expired has nothing left to refund.
local at = tonumber(ARGV[1])
local live = KEYS[1]
for i = 1, (#KEYS - 1) / 2 do
    local events, counts = KEYS[2*i], KEYS[2*i+1]
    local cost, window = tonumber(ARGV[2*i]), tonumber(ARGV[2*i+1])
    local size = math.max(1, math.floor(window / 64))
    local tick = tostring(math.floor(at / size) * size)
    local have = tonumber(redis.call('HGET', counts, tick) or '0')
    local take = math.min(have, cost)
    if take > 0 then
        if take == have then
            redis.call('HDEL', counts, tick)
            redis.call('ZREM', events, tick)
        else
            redis.call('HINCRBY', counts, tick, -take)
        end
        if redis.call('HINCRBY', counts, 'total', -take) <= 0 then
            redis.call('DEL', events, counts)
            redis.call('ZREM', live, events)
        end
    end
end
return 0
