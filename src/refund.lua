-- Gives back units charged at server time ARGV[1], for selections that
-- succeeded. KEYS are the same as for the check script. Then each bucket has
-- two values: the units to give back and its window in ms. A slot that has
-- already expired has nothing left to give back.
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
