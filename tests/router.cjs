const { test } = require('node:test')
const assert = require('node:assert/strict')
const { once } = require('node:events')
const { createServer } = require('node:net')
const { spawn } = require('node:child_process')
const { randomUUID, generateKeyPairSync, sign } = require('node:crypto')
const { accessSync, constants, readFileSync, mkdtempSync, writeFileSync, rmSync } = require('node:fs')
const { tmpdir } = require('node:os')
const { resolve } = require('node:path')
const { setTimeout: delay } = require('node:timers/promises')
const subgraph = require('../examples/subgraph.cjs')

const binary = process.env.ROUTER_BINARY ? resolve(process.env.ROUTER_BINARY) : resolve(__dirname, '../target/debug/hive-router-ratelimit')
accessSync(binary, constants.X_OK)
const sdl = readFileSync(resolve(__dirname, '../examples/supergraph.graphql'), 'utf8')
const prefix = 'test-' + randomUUID()
const redisMode = process.env.TEST_REDIS_MODE ?? 'standalone'
const caCert = process.env.TEST_REDIS_CA_CERT

async function listen(server) {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  return server.address().port
}

async function start(t, graph, options = {}) {
  const temp = mkdtempSync(resolve(tmpdir(), 'hive-rl-'))
  const reservation = createServer()
  const port = await listen(reservation)
  reservation.close()
  if (options.jwks) writeFileSync(resolve(temp, 'keys.json'), JSON.stringify(options.jwks))
  const config = `
${options.prometheus ? `telemetry:
  metrics:
    exporters:
      - kind: prometheus
        path: /metrics` : ''}
${options.jwks ? `jwt:
  enabled: true
  allowed_algorithms: [RS256]
  jwks_providers:
    - source: file
      path: ./keys.json` : ''}
http:
  workers: 2
  host: 127.0.0.1
  port: ${port}
traffic_shaping:
  router:
    dedupe:
      enabled: true
query_planner:
  arguments_to_variables: ${options.lift ?? true}
supergraph:
  source: file
  path: ./supergraph.graphql
  poll_interval: 100ms
plugins:
  rate_limit:
    enabled: true
    config:
      require_rules: true
${(options.identityHeader ?? !options.jwks) ? '      identity_header: x-test-user' : ''}
${options.capacity ? '      max_buckets: 1' : ''}
${options.trusted ? '      trusted_proxies: ' + JSON.stringify(options.trusted) : ''}
${options.operationBuckets ? '      max_operation_buckets: ' + options.operationBuckets : ''}
${options.callerBuckets ? '      max_caller_buckets: ' + options.callerBuckets : ''}
${options.extra ?? ''}
${options.redis ? `      redis:
        prefix: ${prefix}
        url_env: TEST_REDIS_URL
${redisMode === 'standalone' ? '' : '        mode: ' + JSON.stringify(redisMode)}
${options.auth ? '        auth: ' + JSON.stringify(options.auth) : ''}
${caCert && !options.outage && !options.untrusted ? '        ca_cert_path: ' + JSON.stringify(resolve(caCert)) : ''}
${options.onError ? '        on_error: ' + options.onError : ''}
        timeout_ms: 2000` : ''}
`
  const reload = text => writeFileSync(resolve(temp, 'supergraph.graphql'), text)
  reload(graph)
  writeFileSync(resolve(temp, 'router.config.yaml'), config)
  // Keep the test isolated from a developer's real supergraph and credentials.
  const env = { PATH: process.env.PATH, HOST: '127.0.0.1', PORT: String(port), HOME: temp, ...options.authEnv }
  if (options.redis) env.TEST_REDIS_URL = options.url ?? process.env.TEST_REDIS_URL
  if (options.outage) env.TEST_REDIS_URL = 'redis://127.0.0.1:1'
  const router = spawn(binary, [], { cwd: temp, env })
  let logs = ''
  for (const stream of [router.stdout, router.stderr]) stream.on('data', b => { logs = (logs + b).slice(-6000) })
  const exited = once(router, 'exit')
  t.after(async () => {
    router.kill()
    const timer = setTimeout(() => router.kill('SIGKILL'), 3000)
    await exited
    clearTimeout(timer)
    rmSync(temp, { recursive: true })
  })

  async function send(query, user, variables = {}, operationName) {
    const response = await fetch('http://127.0.0.1:' + port + '/graphql', {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...(typeof user === 'string' ? { 'x-test-user': user } : user) },
      body: JSON.stringify({ query, variables, operationName }),
      signal: AbortSignal.timeout(6000),
    })
    return { status: response.status, ...await response.json() }
  }
  // Prometheus samples as { name, labels, value }.
  async function metrics() {
    const text = await (await fetch('http://127.0.0.1:' + port + '/metrics')).text()
    return text.split('\n').filter(l => l && !l.startsWith('#')).map(line => {
      const [, name, labels = '', value] = line.match(/^(\w+)(?:\{(.*)\})? (\S+)$/)
      return { name, labels: Object.fromEntries([...labels.matchAll(/(\w+)="([^"]*)"/g)].map(m => [m[1], m[2]])), value: Number(value) }
    })
  }
  for (let i = 0; i < 200 && router.exitCode === null; i++) {
    const res = await send('{ping}', 'startup').catch(() => null)
    if (res?.data?.ping === 'pong') return { send, reload, metrics, logs: () => logs }
    await delay(50)
  }
  throw new Error('Router did not start\n' + logs)
}

function admitted(res) {
  assert.equal(res.status, 200, JSON.stringify(res))
  assert.ok(res.data && !res.errors, JSON.stringify(res))
  return res.data
}

// The value of the one sample with this name and these labels, or undefined.
function sample(samples, name, labels = {}) {
  const found = samples.filter(s => s.name === name && Object.entries(labels).every(([k, v]) => s.labels[k] === v))
  assert.ok(found.length <= 1, name + ' ' + JSON.stringify(found))
  return found[0]?.value
}

function denied(res, field) {
  assert.equal(res.status, 429, JSON.stringify(res))
  assert.deepEqual(res.errors[0].extensions, { code: 'RATE_LIMITED', field })
  assert.equal(res.data, undefined)
  return res.errors[0].message
}

if (process.env.TEST_REDIS_TLS_FIXTURE) {
  require('./cloud-auth.cjs')({ listen, start, admitted, denied, sdl, redisMode })
}

for (const mode of ['memory', 'inline literals', ...(process.env.TEST_REDIS_URL ? ['redis'] : [])]) {
  test(mode, async t => {
    const redis = mode === 'redis'
    let requests = 0
    const server = subgraph(async query => {
      requests++
      if (query.includes('search')) await delay(15)
    })
    const port = await listen(server)
    t.after(() => server.close())
    const graph = sdl.replace('127.0.0.1:4101', '127.0.0.1:' + port)
    const { send, reload, logs } = await start(t, graph, { redis, lift: mode !== 'inline literals' })
    const other = redis ? (await start(t, graph, { redis })).send : send

    await t.test('caller, alias and custom message', async () => {
      admitted(await send('{search}', 'a'))
      admitted(await other('{alias:search}', 'a'))
      assert.equal(denied(await send('{search}', 'a'), 'Query.search'), 'Please slow down.')
      admitted(await send('{search}', 'b'))
      admitted(await send('{ping}', 'a'))
    })
    await t.test('literal, variable, ID coercion and operation default', async () => {
      admitted(await send('{product(id: 1){id}}', 'id'))
      denied(await other('query($id:ID!){product(id:$id){id}}', 'id', { id: '1' }), 'Query.product')
      admitted(await send('{product(id:"2"){id}}', 'id'))
      denied(await send('query($id:ID!="2"){product(id:$id){id}}', 'id'), 'Query.product')
    })
    await t.test('nested argument paths and input defaults', async () => {
      admitted(await send('{lookup(input:{userId:"1"})}', 'nested'))
      denied(await send('query($x:Lookup!){lookup(input:$x)}', 'nested', { x: { userId: '1', filter: 'b' } }), 'Query.lookup')
      admitted(await send('query($i:ID!){lookup(input:{userId:$i})}', 'nested', { i: '2' }))
      denied(await send('{lookup(input:{userId:2})}', 'nested'), 'Query.lookup')
      admitted(await send('{lookup(input:{})}', 'nested'))
      denied(await send('{lookup(input:{userId:"guest"})}', 'nested'), 'Query.lookup')
    })
    await t.test('only selected operations, expanded fragments and conditions count', async () => {
      admitted(await send('query A {viewer{email}} query B {ping}', 'fragment', {}, 'B'))
      admitted(await send('query($show:Boolean!){ping viewer @include(if:$show){email}}', 'fragment', { show: false }))
      admitted(await send('{ping viewer @skip(if:true){email}}', 'fragment'))
      admitted(await send('{viewer{...F}} fragment F on Viewer {email}', 'fragment'))
      denied(await send('{viewer{... on Viewer {email}}}', 'fragment'), 'Viewer.email')
    })
    await t.test('weighted mutations stop before the subgraph; denial spends nothing', async () => {
      const query = 'mutation($xs:[String!]!){submit(items:$xs)}'
      admitted(await send(query, 'bulk', { xs: ['a','b'] }))
      const before = requests
      denied(await other('mutation{submit(items:["c","d"])}', 'bulk'), 'Mutation.submit')
      assert.equal(requests, before)
      admitted(await send('mutation{submit(items:"c")}', 'bulk'))
      denied(await send(query, 'bulk', { xs: [] }), 'Mutation.submit')
    })
    await t.test('atomic multi-field denial and alias aggregation', async () => {
      const before = requests
      denied(await send('{viewer{email} a:search b:search c:search}', 'batch'), 'Query.search')
      assert.equal(requests, before)
      admitted(await send('{viewer{email} a:search b:search}', 'batch'))
      denied(await send('{search}', 'batch'), 'Query.search')
    })
    await t.test('only failed logins count, and attempts in flight are reserved', async () => {
      const login = (user, password) => send('mutation($u:String!,$p:String!){login(user:$u,password:$p)}', 'login', { u: user, p: password })
      // Redis refunds run after the response, so allow them to land.
      const settle = () => delay(redis ? 100 : 0)
      for (let i = 0; i < 3; i++) {
        assert.equal(admitted(await login('ada', 'secret')).login, true)
        await settle()
      }
      for (let i = 0; i < 2; i++) {
        const res = await login('ada', 'wrong')
        assert.equal(res.status, 200, JSON.stringify(res))
        assert.equal(res.data.login, null, JSON.stringify(res))
        assert.ok(res.errors.length, JSON.stringify(res))
        await settle()
      }
      assert.equal(denied(await login('ada', 'secret'), 'Mutation.login'), 'Too many failed attempts.')
      admitted(await login('grace', 'secret'))
      await settle()
      // Parallel guesses can't outrun the limit: each one holds its charge.
      const before = requests
      const burst = await Promise.all(Array.from({ length: 10 }, () => login('burst', 'wrong')))
      assert.equal(burst.filter(r => r.status === 429).length, 8)
      assert.equal(requests - before, 2)
    })
    if (redis) await t.test('multi-field accounting across callers and routers', async () => {
      const users = Array.from({ length: 48 }, (_, i) => 'shard-' + i)
      const query = '{a:product(id:1){id} b:product(id:2){id} search}'
      await Promise.all(users.map(async user => {
        admitted(await send(query, user))
        denied(await other('{search product(id:2){id}}', user), 'Query.product')
        admitted(await other('{search}', user))
        denied(await send('{search}', user), 'Query.search')
      }))
    })
    await t.test('simultaneous queries with router deduplication enabled', async () => {
      const results = await Promise.all(Array.from({ length: 20 }, (_, i) =>
        (i % 2 ? send : other)('{search}', 'parallel')))
      assert.equal(results.filter(r => r.status === 200).length, 2)
      assert.equal(results.filter(r => r.status === 429).length, 18)
    })
    await t.test('overlapping identical queries through a named fragment', async () => {
      const query = '{...F} fragment F on Query { alias:search }'
      const results = await Promise.all(Array.from({ length: 10 }, () => send(query, 'frag-parallel')))
      assert.equal(results.filter(r => r.status === 200).length, 2)
      assert.equal(results.filter(r => r.status === 429).length, 8)
    })
    await t.test('invalid reload keeps existing rules and counters', async () => {
      admitted(await send('{search}', 'invalid'))
      reload(graph.replace('max: 2', 'max: 0'))
      for (let i = 0; i < 80 && !logs().includes('Invalid @rateLimit'); i++) await delay(50)
      assert.match(logs(), /Invalid @rateLimit on Query.search/)
      admitted(await send('{search}', 'invalid'))
      denied(await send('{search}', 'invalid'), 'Query.search')
    })
    await t.test('live schema reload and window expiry', async () => {
      reload(graph.replace('max: 2, window: "1m"', 'max: 1, window: "500ms"').replace('Please slow down.', 'Reloaded'))
      for (let i = 0; i < 60; i++) {
        const res = await send('{a:search b:search}', 'reload' + i)
        if (res.status === 429) {
          assert.equal(denied(res, 'Query.search'), 'Reloaded')
          admitted(await send('{search}', 'expiry'))
          denied(await send('{search}', 'expiry'), 'Query.search')
          await delay(550)
          admitted(await send('{search}', 'expiry'))
          return
        }
        await delay(50)
      }
      assert.fail('schema was not reloaded')
    })
    if (redis) await t.test('partial window expiry preserves more recent charges', async () => {
      reload(graph.replace('max: 2, window: "1m"', 'max: 2, window: "2s"'))
      // Wait until the previous one-per-window policy is replaced.
      for (let i = 0; i < 50; i++) {
        if ((await send('{a:search b:search}', 'warm' + i)).status === 200) break
        await delay(50)
      }
      admitted(await send('{search}', 'rolling'))
      await delay(1000)
      admitted(await send('{search}', 'rolling'))
      denied(await send('{search}', 'rolling'), 'Query.search')
      await delay(1100)
      denied(await send('{a:search b:search}', 'rolling'), 'Query.search')
      admitted(await send('{search}', 'rolling'))
      denied(await send('{search}', 'rolling'), 'Query.search')
    })
  })
}

test('default caller uses verified issuer and subject, then peer IP', async t => {
  const { privateKey, publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 })
  const jwks = { keys: [{ ...publicKey.export({ format: 'jwk' }), kid: 'local', alg: 'RS256', use: 'sig' }] }
  const encode = obj => Buffer.from(JSON.stringify(obj)).toString('base64url')
  function auth(sub, iss = 'one', extra = {}) {
    const header = encode({ kid: 'local', alg: 'RS256' })
    const claims = encode({ sub, iss, jti: randomUUID(), exp: Math.floor(Date.now() / 1000) + 60, ...extra })
    const data = header + '.' + claims
    const signature = sign('RSA-SHA256', Buffer.from(data), privateKey).toString('base64url')
    return { authorization: 'Bearer ' + data + '.' + signature }
  }
  const server = subgraph()
  const port = await listen(server)
  t.after(() => server.close())
  const { send } = await start(t, sdl.replace('127.0.0.1:4101', '127.0.0.1:' + port), { jwks })
  const query = '{viewer{email}}'
  admitted(await send(query, auth('one')))
  denied(await send(query, auth('one')), 'Viewer.email')
  admitted(await send(query, auth('two')))
  admitted(await send(query, auth('one', 'two')))
  admitted(await send(query, { 'x-forwarded-for': '192.0.2.1' }))
  denied(await send(query, { 'x-forwarded-for': '192.0.2.2' }), 'Viewer.email')

  // A trusted header wins, and callers without it keep their JWT identity.
  const headed = (await start(t, sdl.replace('127.0.0.1:4101', '127.0.0.1:' + port), { jwks, identityHeader: true })).send
  admitted(await headed(query, auth('one')))
  denied(await headed(query, auth('one')), 'Viewer.email')
  admitted(await headed(query, { ...auth('one'), 'x-test-user': 'header' }))
  denied(await headed(query, { ...auth('two'), 'x-test-user': 'header' }), 'Viewer.email')
  admitted(await headed(query, auth('two')))

  // Tenants share a quota; callers without the claim keep their own.
  const extra = `      identity_claims: [org.id]
      bypass:
        scopes: [ratelimit:bypass]
        claims: { roles: admin }`
  const tenant = (await start(t, sdl.replace('127.0.0.1:4101', '127.0.0.1:' + port), { jwks, extra })).send
  admitted(await tenant(query, auth('a', 'one', { org: { id: 'acme' } })))
  denied(await tenant(query, auth('b', 'one', { org: { id: 'acme' } })), 'Viewer.email')
  admitted(await tenant(query, auth('b', 'one', { org: { id: 'other' } })))
  admitted(await tenant(query, auth('c')))
  denied(await tenant(query, auth('c')), 'Viewer.email')
  admitted(await tenant(query, auth('d', 'one', { org: { id: 'acme' }, scope: 'read ratelimit:bypass' })))
  admitted(await tenant(query, auth('e', 'one', { org: { id: 'acme' }, roles: ['user', 'admin'] })))
  denied(await tenant(query, auth('f', 'one', { org: { id: 'acme' }, roles: ['user'] })), 'Viewer.email')
})

test('YAML rules, global operation limit and network bypass', async t => {
  const server = subgraph()
  const port = await listen(server)
  t.after(() => server.close())
  const graph = sdl.replace('127.0.0.1:4101', '127.0.0.1:' + port)
  const extra = `      rules:
        - field: Query.search
          max: 1
          message: From YAML
        - field: Query.ping
          max: 100
      global:
        max: 3
        message: Too many operations
      bypass:
        networks: [192.0.2.0/24]`
  const { send } = await start(t, graph, { trusted: ['127.0.0.1'], extra })
  admitted(await send('{search}', 'yaml'))
  assert.equal(denied(await send('{search}', 'yaml'), 'Query.search'), 'From YAML')
  for (let i = 0; i < 3; i++) admitted(await send('{ping}', 'global'))
  const res = await send('{ping}', 'global')
  assert.equal(res.status, 429, JSON.stringify(res))
  assert.deepEqual(res.errors[0].extensions, { code: 'RATE_LIMITED' })
  assert.equal(res.errors[0].message, 'Too many operations')
  admitted(await send('{ping}', { 'x-test-user': 'global', 'x-forwarded-for': '192.0.2.7' }))
  admitted(await send('{ping}', 'someone-else'))
})

test('client address behind trusted proxies', async t => {
  const server = subgraph()
  const port = await listen(server)
  t.after(() => server.close())
  const graph = sdl.replace('127.0.0.1:4101', '127.0.0.1:' + port)
  const { send } = await start(t, graph, { identityHeader: false, trusted: ['127.0.0.0/8', '10.0.0.0/8'] })
  const query = '{viewer{email}}'
  admitted(await send(query, { 'x-forwarded-for': '192.0.2.1, 10.0.0.1' }))
  // A client-supplied entry left of the real client is ignored.
  denied(await send(query, { 'x-forwarded-for': '6.6.6.6, 192.0.2.1' }), 'Viewer.email')
  admitted(await send(query, { 'x-forwarded-for': '192.0.2.2' }))
  // IPv6 clients in one /64 share a bucket.
  admitted(await send(query, { 'x-forwarded-for': '2001:db8:0:1::1' }))
  denied(await send(query, { 'x-forwarded-for': '2001:db8:0:1::2' }), 'Viewer.email')
  admitted(await send(query, { 'x-forwarded-for': '2001:db8:0:2::1' }))
})

for (const redis of [false, ...(process.env.TEST_REDIS_URL ? [true] : [])]) test(redis ? 'Redis bounds distinct buckets per operation and caller' : 'distinct buckets per operation and per caller are bounded', async t => {
  const server = subgraph()
  const port = await listen(server)
  t.after(() => server.close())
  const graph = sdl.replace('127.0.0.1:4101', '127.0.0.1:' + port)
  const { send } = await start(t, graph, { redis, operationBuckets: 2, callerBuckets: 3 })
  const res = await send('{a:product(id:1){id} b:product(id:2){id} c:product(id:3){id}}', 'wide')
  assert.equal(res.status, 400, JSON.stringify(res))
  assert.equal(res.errors[0].extensions.code, 'RATE_LIMIT_TOO_MANY_BUCKETS')
  // Repeating a bucket does not count against the operation bound.
  admitted(await send('{a:search b:search product(id:1){id}}', 'many'))
  admitted(await send('{product(id:2){id}}', 'many'))
  const full = await send('{product(id:3){id}}', 'many')
  assert.equal(full.status, 429, JSON.stringify(full))
  assert.equal(full.errors[0].extensions.code, 'RATE_LIMITED')
  // A quota violation is still reported as such.
  denied(await send('{search}', 'many'), 'Query.search')
  admitted(await send('{product(id:3){id}}', 'someone-else'))
})

for (const redis of [false, ...(process.env.TEST_REDIS_URL ? [true] : [])]) test(redis ? 'Redis metrics through the Router exporter' : 'metrics through the Router exporter', async t => {
  const server = subgraph()
  const port = await listen(server)
  t.after(() => server.close())
  const graph = sdl.replace('127.0.0.1:4101', '127.0.0.1:' + port)
  const { send, metrics } = await start(t, graph, { redis, prometheus: true, operationBuckets: 2 })
  const user = 'metrics-' + randomUUID()
  admitted(await send('{search}', user))
  admitted(await send('{search}', user))
  denied(await send('{search}', user), 'Query.search')
  const wide = await send('{a:product(id:1){id} b:product(id:2){id} c:product(id:3){id}}', user)
  assert.equal(wide.status, 400, JSON.stringify(wide))
  // A failed login keeps its unit; a successful one is refunded.
  await send('mutation{login(user:"m",password:"wrong")}', user)
  admitted(await send('mutation{login(user:"m",password:"secret")}', user))
  // Unprotected operations are not counted.
  admitted(await send('{ping}', user))
  let samples
  for (let i = 0; i < 50; i++) {
    samples = await metrics()
    if (sample(samples, 'hive_rate_limit_refunds_total') === 1 && (!redis || sample(samples, 'hive_rate_limit_redis_duration_seconds_count', { script: 'refund', result: 'ok' }) === 1)) break
    await delay(50)
  }
  const decisions = outcome => sample(samples, 'hive_rate_limit_decisions_total', { outcome })
  assert.equal(decisions('admitted'), 4)
  assert.equal(sample(samples, 'hive_rate_limit_decisions_total', { outcome: 'limited', field: 'Query.search' }), 1)
  assert.equal(decisions('too_many_buckets'), 1)
  assert.equal(decisions('unavailable'), undefined)
  assert.equal(sample(samples, 'hive_rate_limit_refunds_total'), 1)
  if (redis) {
    assert.equal(sample(samples, 'hive_rate_limit_redis_up'), 1)
    assert.equal(sample(samples, 'hive_rate_limit_redis_duration_seconds_count', { script: 'check', result: 'ok' }), 5)
    assert.equal(sample(samples, 'hive_rate_limit_redis_duration_seconds_count', { script: 'refund', result: 'ok' }), 1)
    assert.equal(sample(samples, 'hive_rate_limit_buckets_limit', { store: 'memory' }), undefined)
  } else {
    assert.equal(sample(samples, 'hive_rate_limit_buckets_limit', { store: 'memory' }), 100000)
    // search, plus the failed login's bucket; the startup user's ping is unprotected.
    assert.equal(sample(samples, 'hive_rate_limit_buckets_usage', { store: 'memory' }), 2)
  }
  // A full bucket rejects again without a round trip.
  denied(await send('{search}', user), 'Query.search')
  if (redis) assert.equal(sample(await metrics(), 'hive_rate_limit_redis_cached_denials_total'), 1)
})

const failureCases = [['memory capacity', { capacity: true }]]
if (process.env.TEST_REDIS_URL) {
  failureCases.push(['Redis outage', { redis: true, outage: true }])
  failureCases.push(['Redis outage with local fallback', { redis: true, outage: true, onError: 'local' }])
  failureCases.push(['Redis outage admitting everything', { redis: true, outage: true, onError: 'allow' }])
}
// Only the disposable cluster has a CA known to be outside the system trust store.
if (process.env.TEST_REDIS_PRIVATE_CA === '1') failureCases.push(['Redis untrusted certificate', { redis: true, untrusted: true }])
for (const [name, options] of failureCases) {
  test(name, async t => {
    const server = subgraph()
    const port = await listen(server)
    t.after(() => server.close())
    const { send, metrics, logs } = await start(t, sdl.replace('127.0.0.1:4101', '127.0.0.1:' + port), { ...options, prometheus: true })
    if (options.onError === 'local') {
      admitted(await send('{search}', 'second'))
      admitted(await send('{search}', 'second'))
      denied(await send('{search}', 'second'), 'Query.search')
      const samples = await metrics()
      assert.equal(sample(samples, 'hive_rate_limit_redis_up'), 0)
      assert.equal(sample(samples, 'hive_rate_limit_redis_fallbacks_total', { on_error: 'local' }), 3)
      assert.equal(sample(samples, 'hive_rate_limit_buckets_usage', { store: 'local_fallback' }), 1)
      return
    }
    if (options.onError === 'allow') {
      for (let i = 0; i < 4; i++) admitted(await send('{search}', 'second'))
      return
    }
    if (options.capacity) admitted(await send('{search}', 'first'))
    const res = await send('{search}', 'second')
    assert.equal(res.status, 503)
    assert.equal(res.errors[0].extensions.code, 'RATE_LIMIT_UNAVAILABLE')
    admitted(await send('{ping}', 'second'))
    assert.equal(sample(await metrics(), 'hive_rate_limit_decisions_total', { outcome: 'unavailable' }), 1)
    if (options.capacity) assert.match(logs(), /Rate limit memory is full/)
  })
}
