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

Here, a caller gets 30 searches per minute, 10 product lookups per minute **per ID**, and 100 submitted items per hour. All limits use sliding windows. Run one Router with in-memory counters or share quotas across replicas with standalone or clustered Redis or Valkey.

This independent community plugin supports the five [Hive Gateway directive arguments](https://the-guild.dev/graphql/hive/docs/gateway/other-features/security/rate-limiting). It targets **Hive Router 0.4.0**. Router [compiles Rust plugins into its binary](https://the-guild.dev/graphql/hive/docs/router/customizations/plugin-system/usage), so you need the included binary or your own custom build. The stock Router image cannot load the plugin from YAML alone.

## Try it locally

Install the binary with Rust 1.98 or later, a C/C++ toolchain and CMake. Development and CI use [Hive Router 0.4.0's Rust 1.99.1 toolchain](https://github.com/graphql-hive/router/blob/55f53b5ee489b6fa944260326f67c3bcaea5d96e/rust-toolchain.toml). This command builds with Redis support and uses the GraphiQL explorer so installation requires no npm.

```sh
cargo install --locked hive-ratelimit-plugin --features redis,graphiql
```

Choose the storage and authentication features at build time. Each cloud feature includes Redis and pulls in only the selected provider's SDK. For example, use `--features gcp-iam,graphiql` for Google Cloud. See [cloud authentication](#cloud-authentication) for the corresponding Router YAML.

| Cargo feature | Included support |
| --- | --- |
| None (default) | In-memory counters |
| `redis` | Redis and Valkey, including passwords, TLS, proxies and clusters |
| `aws-iam` | IAM for ElastiCache and MemoryDB |
| `azure-entra` | Microsoft Entra for Azure Managed Redis |
| `gcp-iam` | IAM for Memorystore for Redis Cluster and Memorystore for Valkey |
| `cloud-auth` | All three cloud features |

Omit `graphiql` to keep Hive Router's default Hive Laboratory explorer, which requires npm and access to the npm registry at build time. The prebuilt [Linux x86-64 binary](https://github.com/davidweterings/hive-ratelimit-plugin/releases/latest) includes Hive Laboratory and `cloud-auth`. All storage options beyond memory require explicit configuration.

**Minimal Linux images** need a system CA bundle for Hive Router to load the supergraph, even with in-memory quotas. Install `ca-certificates` in the image or set `SSL_CERT_FILE` to a readable PEM trust bundle. If the Router logs `no native root CA certificates found`, check this bundle first. Configure a private Redis CA separately with `redis.ca_cert_path`.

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

Enable `redis` or one of the cloud features. Set `RATE_LIMIT_REDIS_URL` in the Router environment to the write or discovery URL. With a password, use a URL like `rediss://user:password@cache.example.com:6379` and percent-encode credentials. For [cloud authentication](#cloud-authentication), use a credential-free URL such as `rediss://cache.example.com:6379`. Replace the memory configuration with the following and choose the mode for your endpoint.

```yaml
plugins:
  rate_limit:
    enabled: true
    config:
      require_rules: true
      redis:
        url_env: RATE_LIMIT_REDIS_URL
        prefix: catalog-production
        mode: cluster
        timeout_ms: 2000
        # ca_cert_path: /etc/redis/server-ca.pem
```

| `redis.mode` | Use when | What the Router does |
| --- | --- | --- |
| `standalone` (default) | One writable endpoint without slot restrictions | Connects directly and preserves the 0.1.1 key format. |
| `cluster` | The service exposes the Redis Cluster API | Discovers primaries from a seed URL, routes by slot and follows redirects. |
| `proxy` | The service routes requests behind one endpoint and enforces slot restrictions | Uses the same tagged keys as cluster mode without requesting topology. |

**No separate Lua installation is needed.** The Router sends an [embedded script](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/src/window.lua) to Redis or Valkey. It uses server time to expire old charges, checks every bucket and charges the whole operation only if it fits. In cluster and proxy modes the keys use a [hash tag](https://redis.io/docs/latest/operate/oss_and_stack/reference/cluster-spec/#hash-tags) derived from the caller and prefix. This keeps one caller's fields and arguments in one slot for atomic checks while distributing callers across shards. A shared anonymous identity can concentrate traffic on one shard.

Use the same unique `prefix` per graph and environment across all replicas. Omit braces in cluster and proxy prefixes. Switching between untagged and tagged modes starts fresh counters. Coordinate the switch across replicas to avoid splitting quotas. `max_events` applies only to memory storage.

#### Managed Redis and Valkey

These settings follow the providers' documented protocols. CI tests real Redis and Valkey clusters with TLS and restricted users. It simulates a slot-enforcing proxy by blocking discovery on a single node. The hosted services have not been tested directly.

| Service | Mode and endpoint |
| --- | --- |
| Google Cloud [Memorystore for Valkey with cluster mode disabled](https://docs.cloud.google.com/memorystore/docs/valkey/cluster-mode-enabled-and-disabled) | `standalone` with the primary endpoint |
| Google Cloud [Memorystore for Redis Cluster](https://docs.cloud.google.com/memorystore/docs/cluster/general-best-practices) or [Valkey with cluster mode enabled](https://docs.cloud.google.com/memorystore/docs/valkey/cluster-mode-enabled-and-disabled) | `cluster` with the discovery endpoint |
| [Azure Managed Redis](https://learn.microsoft.com/azure/redis/choose-clustering-policy) | OSS clustering uses `cluster`, Enterprise uses `proxy`, Non-clustered uses `standalone`. Start on port 10000. |
| [AWS ElastiCache](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/wwe-troubleshooting.html) | `cluster` for Serverless or the configuration endpoint with cluster mode enabled. Use `standalone` for the cluster-mode-disabled primary. |
| [Amazon MemoryDB](https://docs.aws.amazon.com/memorydb/latest/devguide/nodes-connecting.html) | `cluster` with the cluster endpoint |

- **Network and TLS.** Use `rediss://` for TLS. The default trust store is the system's. Set `ca_cert_path` to a PEM CA bundle for a private CA, such as a [Memorystore instance CA](https://docs.cloud.google.com/memorystore/docs/valkey/manage-in-transit-encryption). In cluster mode the Router needs network access to every discovered node and a certificate valid for each advertised hostname or IP. Use database 0.
- **Authentication.** The URL and CA bundle are read at startup. Restart the Router when rotating a static password, access key or CA file. Use `redis.auth` below for automatic token management.
- **Permissions.** Allow access to `<prefix>:*`, connection setup, `PING`, `EVALSHA`, `TIME`, `HGET`, `HSET`, `HDEL`, `HINCRBY`, `DEL`, `ZADD`, `ZRANGEBYSCORE`, `ZREMRANGEBYSCORE` and `PEXPIRE`. Standalone mode loads missing scripts with `SCRIPT LOAD`. Cluster and proxy modes use `EVAL` on the owning shard after a cache miss. Cluster mode also needs `CLUSTER SLOTS` and `ASKING`.
- **Capacity.** Reserve enough space and use `noeviction` where available. Eviction or failover can lose active counters. [ElastiCache Serverless](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/RedisConfiguration.html) has a fixed `volatile-lru` policy. Use a node-based cache with `noeviction` if early eviction is unacceptable.

The connection opens on first use. `timeout_ms` defaults to 500 and includes connection setup and cluster discovery. A storage error or timeout returns HTTP 503 with `RATE_LIMIT_UNAVAILABLE` for protected operations. A timed-out write may have reached the server. Unprotected operations need no Redis access.

#### Cloud authentication

Use a verified `rediss://` endpoint with **no username or password in the URL**. Under `plugins.rate_limit.config.redis`, add one of the following `auth` blocks alongside `url_env`, `prefix` and `mode`. Build with the matching Cargo feature. The initial request may need to contact an identity service, so allow time for it in `timeout_ms`, for example `5000`. Keep tokens and private keys out of Router YAML.

**AWS IAM** (`aws-iam`)

```yaml
auth:
  provider: aws_iam
  service: elasticache_serverless
  resource: catalog-prod
  region: eu-west-1
  username: limiter
```

Set `service` to `elasticache`, `elasticache_serverless` or `memorydb`. Use the lowercase replication group ID, serverless cache name or MemoryDB cluster name as `resource`. Put the DNS endpoint in the URL. Create an IAM-enabled Redis user and grant the workload [`elasticache:Connect`](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/auth-iam.html) or [`memorydb:Connect`](https://docs.aws.amazon.com/memorydb/latest/devguide/auth-iam.html) on both the resource and user. ElastiCache requires identical user ID and username.

The AWS SDK resolves credentials from its default chain, including workload roles. The Router signs a 15-minute SigV4 token locally and renews it after 12 minutes or sooner if the AWS session expires earlier. It sends fresh credentials to open connections.

**Microsoft Entra** (`azure-entra`)

```yaml
auth:
  provider: azure_entra
  object_id: 00000000-0000-0000-0000-000000000001
  credential: managed_identity
```

Grant the identity [data access to Azure Managed Redis](https://learn.microsoft.com/azure/redis/entra-for-authentication). Use its **principal object ID** for the Redis username. The Azure client ID selects the identity separately. The SDK requests `https://redis.azure.com/.default`. The Router renews the token and sends `AUTH` on live connections before expiry.

| `credential` | Environment |
| --- | --- |
| `managed_identity` (default) | System-assigned by default. Set `AZURE_CLIENT_ID` for a user-assigned managed identity. |
| `workload_identity` | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_FEDERATED_TOKEN_FILE` |
| `client_secret` | `AZURE_TENANT_ID`, `AZURE_CLIENT_ID`, `AZURE_CLIENT_SECRET` |

**Google Cloud IAM** (`gcp-iam`)

```yaml
auth:
  provider: gcp_iam
```

Enable IAM authentication and in-transit encryption. Grant the workload `roles/redis.dbConnectionUser` for [Memorystore for Redis Cluster](https://docs.cloud.google.com/memorystore/docs/cluster/manage-iam-auth) or `roles/memorystore.dbConnectionUser` for [Memorystore for Valkey](https://docs.cloud.google.com/memorystore/docs/valkey/manage-iam-auth). Configure `ca_cert_path` for the instance CA where needed.

The Router uses [Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials) with the `cloud-platform` scope. Prefer an attached service account. The Redis username defaults to `default`. Optionally set `auth.username` to the principal's email. The Google SDK refreshes tokens for new connections, including discovered shards and reconnects. Existing connections stay authenticated after token expiry.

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
hive-ratelimit-plugin = { version = "0.1.3", features = ["redis"] }
```

```rust
use hive_ratelimit_plugin::RateLimitPlugin;
use hive_router::PluginRegistry;

let plugins = PluginRegistry::new().register::<RateLimitPlugin>();
```

Pass the registry to your Router entry point. See the [complete binary](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/src/main.rs) and [Rust API docs](https://docs.rs/hive-ratelimit-plugin).

## Development

From a checkout, run `./scripts/test` for Rust and local HTTP tests without Docker. Run `./scripts/test cluster` for the TLS cluster, proxy and cloud authentication tests. Run `./scripts/test full` for feature isolation, linting, docs, Rust tests, a release build, Redis integration and the crates.io dry run. Cluster tests use Docker, OpenSSL and local identity fixtures. They need no cloud accounts.

See [CONTRIBUTING.md](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/CONTRIBUTING.md) for individual commands and the release process. Contributions are welcome under the [MIT license](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/LICENSE).
