# Rate limiting for Hive Router

[![CI](https://github.com/davidweterings/hive-ratelimit-plugin/actions/workflows/ci.yml/badge.svg)](https://github.com/davidweterings/hive-ratelimit-plugin/actions/workflows/ci.yml)
[![crates.io](https://img.shields.io/crates/v/hive-ratelimit-plugin.svg)](https://crates.io/crates/hive-ratelimit-plugin)
[![API docs](https://docs.rs/hive-ratelimit-plugin/badge.svg)](https://docs.rs/hive-ratelimit-plugin)
[![MIT license](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/LICENSE)

Limit how often a caller can request a GraphQL field. Put the policy in your subgraph schema and enforce it in Hive Router **before any subgraph runs**.

```graphql
type Query {
  search(query: String!): [Product!]!
    @rateLimit(max: 30, window: "1m", message: "Please slow down.")

  product(id: ID!): Product
    @rateLimit(max: 10, window: "1m", identityArgs: ["id"])
}

type Mutation {
  submit(items: [String!]!): Boolean!
    @rateLimit(max: 100, window: "1h", arrayLengthField: "items")
}
```

Here, a caller gets 30 searches per minute, 10 product lookups per minute **per ID**, and 100 submitted items per hour. All limits use sliding windows. Run one Router with in-memory counters or share quotas across replicas with Redis or Valkey.

This independent community plugin supports the five [Hive Gateway directive arguments](https://the-guild.dev/graphql/hive/docs/gateway/other-features/security/rate-limiting). It targets **Hive Router 0.4.0**. Router [compiles Rust plugins into its binary](https://the-guild.dev/graphql/hive/docs/router/customizations/plugin-system/usage), so you need the included binary or your own custom build. The stock Router image cannot load the plugin from YAML alone.

## Try it locally

Install the binary with Rust 1.98 or later, a C/C++ toolchain and CMake. Development and CI use [Hive Router 0.4.0's Rust 1.99.1 toolchain](https://github.com/graphql-hive/router/blob/55f53b5ee489b6fa944260326f67c3bcaea5d96e/rust-toolchain.toml). This command builds with Redis support and uses the GraphiQL explorer so installation requires no npm.

```sh
cargo install --locked hive-ratelimit-plugin --features redis,graphiql
```

Both features are optional. Omit `redis` for memory-only storage. Omit `graphiql` to keep Hive Router's default Hive Laboratory explorer, which requires npm and access to the npm registry at build time. The prebuilt [Linux x86-64 binary](https://github.com/davidweterings/hive-ratelimit-plugin/releases/latest) includes Hive Laboratory and Redis support.

The example includes a GraphQL subgraph and an already composed supergraph. Use Node.js 22+ and npm to run the demo and HTTP tests.

```sh
git clone https://github.com/davidweterings/hive-ratelimit-plugin.git
cd hive-ratelimit-plugin/examples
npm ci
npm start
```

In a second terminal, run `hive-router-ratelimit` from the same **examples** directory. It reads `router.config.yaml` and listens on `127.0.0.1:4000`. If that port is in use, change `http.port` in the YAML and use the new port in the curl command below. To use a checkout without installing the crate, run `cargo run --locked --release --features redis` from that directory instead.

In a third terminal, request the demo's `search` field three times.

```sh
for i in 1 2 3; do
  curl -sS http://127.0.0.1:4000/graphql \
    -H 'content-type: application/json' \
    --data '{"query":"{ search }"}' -w ' HTTP %{http_code}\n'
done
```

The first two requests return HTTP 200. The third returns **HTTP 429** with a GraphQL error.

```json
{
  "errors": [{
    "message": "Please slow down.",
    "extensions": { "code": "RATE_LIMITED", "field": "Query.search" }
  }]
}
```

## Add limits to your graph

### 1. Preserve the directive during composition

Merge these imports with your existing Federation links. Use Federation 2.3 or later.

```graphql
extend schema
  @link(url: "https://specs.apollo.dev/link/v1.0")
  @link(url: "https://specs.apollo.dev/federation/v2.3", import: ["@composeDirective"])
  @link(url: "https://the-guild.dev/graphql/mesh/spec/v1.0", import: ["@rateLimit"])
  @composeDirective(name: "@rateLimit")

directive @rateLimit(
  max: Int
  window: String
  message: String
  identityArgs: [String]
  arrayLengthField: String
) on FIELD_DEFINITION
```

Annotate fields and compose your subgraphs. Check the [composed supergraph](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/examples/supergraph.graphql) for **applications** of `@rateLimit` on fields. A directive definition alone does not enforce anything.

| Argument | Default | Meaning |
| --- | --- | --- |
| `max` | `5` | Positive integer budget per window. |
| `window` | `"1m"` | Sliding duration such as `"500ms"`, `"30s"` or `"1h"`. Use a positive whole number of milliseconds. |
| `message` | `Rate limit exceeded for Type.field` | Literal client-facing message. No interpolation of credentials or argument values. |
| `identityArgs` | `[]` | Append argument values to the caller and field key. Use scalar paths such as `["input.userId"]`. Missing and null values share a key. Paths cannot traverse lists. |
| `arrayLengthField` | None | List argument or nested path. Each item costs one unit. Empty, missing and null lists cost one unit. |

### 2. Enable the plugin

Add this section to your Router YAML and run the custom binary with your usual supergraph source.

```yaml
plugins:
  rate_limit:
    enabled: true
    config:
      require_rules: true
      max_events: 100000
```

- **Caller identity** defaults to the verified JWT issuer and subject, then the direct HTTP peer IP. If neither is available, callers share an anonymous bucket. A reverse proxy can make many callers share one IP.
- **Trusted headers** are opt-in. Set `identity_header: x-authenticated-user` to replace JWT lookup. An absent header falls back to the peer. Only use a header that trusted infrastructure sets or validates. Raw forwarded headers are never automatically trusted.
- **Schema reloads** compile and validate the new rules before use. An invalid reload keeps the previous schema. On an invalid first load, Router stays unready. `require_rules: true` also rejects a graph with zero applications. Its default is false.
- **Memory** is shared across workers in one process. It resets on restart. Each admitted operation uses one event per distinct bucket regardless of array weight. The default `max_events` is 100,000. At capacity, requests needing more space receive HTTP 503. Active quotas are never silently evicted.

### 3. Share counters across replicas (optional)

Enable the `redis` Cargo feature. Set `RATE_LIMIT_REDIS_URL` in the Router environment and replace the memory configuration with the following.

```yaml
plugins:
  rate_limit:
    enabled: true
    config:
      require_rules: true
      redis:
        url_env: RATE_LIMIT_REDIS_URL
        prefix: catalog-production
        timeout_ms: 500
```

Use a unique prefix per graph and environment, identical across replicas. Use a standalone Redis or Valkey endpoint with Lua scripting, sufficient memory and a no-eviction policy. Redis Cluster sharding is unsupported. The plugin uses server time, millisecond-resolution counters, expiring keys and SHA-256 digests of caller and field identity. `max_events` applies only to memory storage.

The connection opens on first use. A storage error or timeout returns HTTP 503 with `RATE_LIMIT_UNAVAILABLE` for protected operations. A timed-out write may have reached the server. Unprotected operations need no Redis access.

## What counts as a call?

- The [analysis hook](https://the-guild.dev/graphql/hive/docs/router/customizations/plugin-system/hooks#on_graphql_analysis) checks the selected, normalized operation. It handles variables, defaults, fragments and `@skip` / `@include`. Distinct aliases cost separately against the same bucket. Selections merged by Router count once.
- **The entire operation must fit.** A quota rejection stops sibling fields too and spends no quota. An admitted request still counts if later authorization, planning or execution fails.
- Fields are charged per selection, independent of how many rows a resolver returns. Subscription setup counts once. Before execution, abstract types are conservative. An interface query can charge rules on possible implementations, and concrete selections honor interface rules.
- With request deduplication enabled, documents mentioning protected field names get separate partitions. This keeps simultaneous callers from sharing an admission decision.
- Use Router's configured supergraph. A separately constructed per-request schema that skips the reload hook fails closed. The supported directive name is `@rateLimit`. Gateway's JavaScript callbacks and wildcard configuration are outside the scope of this plugin.

## Embed in a custom Router

```toml
[dependencies]
hive-router = "=0.4.0"
hive-ratelimit-plugin = { version = "0.1.1", features = ["redis"] }
```

```rust
use hive_ratelimit_plugin::RateLimitPlugin;
use hive_router::PluginRegistry;

let plugins = PluginRegistry::new().register::<RateLimitPlugin>();
```

Pass the registry to your Router entry point. See the [complete binary](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/src/main.rs) and [Rust API docs](https://docs.rs/hive-ratelimit-plugin).

## Development

From a checkout, run `./scripts/test` for Rust and local HTTP tests, or `./scripts/test full` for linting, docs, both feature configurations, a release build, Redis integration and the crates.io dry run. The full suite uses Docker unless you set `TEST_REDIS_URL`.

See [CONTRIBUTING.md](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/CONTRIBUTING.md) for individual commands and the release process. Contributions are welcome under the [MIT license](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/LICENSE).
