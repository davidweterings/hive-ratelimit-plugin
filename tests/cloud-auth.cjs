// Only loaded by the disposable TLS fixture. No cloud account is used.
const { test } = require('node:test')
const assert = require('node:assert/strict')
const { createServer } = require('node:http')
const { readFileSync } = require('node:fs')
const { resolve } = require('node:path')
const { setTimeout: delay } = require('node:timers/promises')
const tls = require('node:tls')
const subgraph = require('../examples/subgraph.cjs')

module.exports = ({ listen, start, admitted, denied, sdl, redisMode }) => {
  const endpoint = new URL(process.env.TEST_REDIS_URL)
  assert.equal(endpoint.hostname, '127.0.0.1')
  const initial = endpoint.password
  const renewed = process.env.TEST_REDIS_RENEWED
  endpoint.username = endpoint.password = ''
  const objectId = '00000000-0000-0000-0000-000000000001'

  async function router(t, auth, authEnv, url = endpoint.href) {
    const server = subgraph()
    const port = await listen(server)
    t.after(() => server.close())
    return start(t, sdl.replace('127.0.0.1:4101', '127.0.0.1:' + port), {
      redis: true, auth, authEnv, url,
    })
  }

  // Forward traffic unmodified to the test node. Keep the synthetic AUTH
  // exchanges per socket so a reconnect cannot pass the renewal assertion.
  async function observe(t) {
    const read = name => readFileSync(resolve(process.env.TEST_REDIS_TLS_FIXTURE, name))
    const exchanges = []
    const bridge = tls.createServer({ cert: read('server.pem'), key: read('server.key') }, socket => {
      const peer = tls.connect({ host: endpoint.hostname, port: endpoint.port, ca: read('ca.pem') })
      const record = { sent: '', received: '', disconnect: () => socket.destroy() }
      exchanges.push(record)
      socket.on('data', chunk => { record.sent += chunk })
      peer.on('data', chunk => { record.received += chunk })
      socket.on('error', () => peer.destroy())
      peer.on('error', () => socket.destroy())
      socket.on('close', () => peer.destroy())
      peer.on('close', () => socket.destroy())
      socket.pipe(peer).pipe(socket)
    })
    const port = await listen(bridge)
    t.after(() => bridge.close())
    return { url: 'rediss://127.0.0.1:' + port, exchanges }
  }

  test('Redis Memorystore IAM uses ADC for protected operations', async t => {
    const proxy = redisMode === 'proxy' ? await observe(t) : undefined
    let calls = 0
    const metadata = createServer((req, res) => {
      const url = new URL(req.url, 'http://localhost')
      assert.equal(req.headers['metadata-flavor'], 'Google')
      assert.equal(url.pathname, '/computeMetadata/v1/instance/service-accounts/default/token')
      assert.equal(url.searchParams.get('scopes'), 'https://www.googleapis.com/auth/cloud-platform')
      calls++
      res.writeHead(200, { 'Metadata-Flavor': 'Google', 'Content-Type': 'application/json' })
      // The Google SDK refreshes short-lived tokens after ten seconds.
      res.end(JSON.stringify({
        access_token: calls === 1 ? initial : renewed,
        expires_in: proxy && calls === 1 ? 3 : 3600,
        token_type: 'Bearer',
      }))
    })
    const port = await listen(metadata)
    t.after(() => metadata.close())
    const { send, logs } = await router(t,
      { provider: 'gcp_iam', username: 'limiter@example.com' },
      { GCE_METADATA_HOST: '127.0.0.1:' + port }, proxy?.url)
    assert.equal(calls, 0)
    for (let i = 0; i < 12; i++) {
      admitted(await send('{product(id:1){id}}', 'gcp-' + i))
      denied(await send('{product(id:1){id}}', 'gcp-' + i), 'Query.product')
    }
    assert.equal(calls, 1)
    if (proxy) {
      for (let i = 0; i < 300 && calls < 2; i++) await delay(50)
      assert.equal(calls, 2)
      const original = proxy.exchanges[0]
      admitted(await send('{search}', 'reconnected'))
      assert.ok(original.sent.includes(initial) && !original.sent.includes(renewed))
      original.disconnect()
      // The first request on a closed connection can fail before redis-rs
      // reconnects. A successful response must use the new token and quota.
      let response
      for (let i = 0; i < 30; i++) {
        await delay(100)
        response = await send('{search}', 'reconnected')
        if (response.status !== 503) break
      }
      admitted(response)
      assert.ok(proxy.exchanges.at(-1).sent.includes(renewed))
      denied(await send('{search}', 'reconnected'), 'Query.search')
    }
    assert.ok(!logs().includes(initial) && !logs().includes(renewed))
  })

  test('Redis Entra uses the principal ID and renews AUTH on an open connection', async t => {
    const proxy = redisMode === 'proxy' ? await observe(t) : undefined
    let calls = 0
    const metadata = createServer((req, res) => {
      const query = new URL(req.url, 'http://localhost').searchParams
      assert.equal(query.get('resource'), 'https://redis.azure.com')
      assert.equal(query.get('client_id'), 'synthetic-client')
      assert.equal(req.headers['x-identity-header'], 'local-only')
      const rotate = ++calls > 1
      res.writeHead(200, { 'Content-Type': 'application/json' })
      res.end(JSON.stringify({
        access_token: rotate ? renewed : initial,
        expires_on: String(Math.floor(Date.now() / 1000) + (rotate || !proxy ? 3600 : 6)),
        resource: query.get('resource'), token_type: 'Bearer',
      }))
    })
    const port = await listen(metadata)
    t.after(() => metadata.close())
    const { send, logs } = await router(t, { provider: 'azure_entra', object_id: objectId }, {
      IDENTITY_ENDPOINT: 'http://127.0.0.1:' + port,
      IDENTITY_HEADER: 'local-only',
      AZURE_CLIENT_ID: 'synthetic-client',
    }, proxy?.url)
    admitted(await send('{search}', 'entra'))
    assert.equal(calls, 1)
    if (proxy) {
      const record = proxy.exchanges[0]
      const received = record.received.length
      for (let i = 0; i < 120 && !record.received.slice(received).includes('+OK'); i++) await delay(50)
      assert.equal(calls, 2)
      assert.equal(proxy.exchanges.length, 1)
      assert.ok(record.sent.includes(initial) && record.sent.includes(renewed))
      assert.ok(record.received.slice(received).includes('+OK'))
    }
    admitted(await send('{search}', 'entra'))
    denied(await send('{search}', 'entra'), 'Query.search')
    assert.ok(!logs().includes(initial) && !logs().includes(renewed))
  })

  if (redisMode === 'proxy') test('Redis rejected AWS IAM signature fails closed without leaking it', async t => {
    const { url, exchanges } = await observe(t)
    const { send, logs } = await router(t, {
      provider: 'aws_iam', service: 'elasticache_serverless',
      region: 'eu-west-1', resource: 'catalog', username: 'limiter',
    }, {
      AWS_ACCESS_KEY_ID: 'EXAMPLEKEY', AWS_SECRET_ACCESS_KEY: 'example-secret',
      AWS_SESSION_TOKEN: 'synthetic-session', AWS_EC2_METADATA_DISABLED: 'true',
    }, url)
    // The local ACL only accepts its generated password. Check the attempted
    // IAM login and verify Router never falls back to another identity.
    const res = await send('{search}', 'aws')
    assert.equal(res.status, 503)
    assert.equal(res.errors[0].extensions.code, 'RATE_LIMIT_UNAVAILABLE')
    const attempt = exchanges[0].sent
    assert.ok(attempt.includes('catalog/?Action=connect&User=limiter&ResourceType=ServerlessCache'))
    assert.ok(attempt.includes('X-Amz-Signature=') && attempt.includes('synthetic-session'))
    assert.doesNotMatch(logs() + JSON.stringify(res), /X-Amz-Signature|synthetic-session|example-secret/)
    admitted(await send('{ping}', 'aws'))
  })
}
