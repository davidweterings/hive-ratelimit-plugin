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

Here, a caller gets 30 searches per minute, 10 product lookups per minute **per ID**, and 100 submitted items per hour. All limits use sliding windows. Each limit keeps a separate counter, called a *bucket*, for every caller, and with `identityArgs` for every argument value. Run one Router with in-memory counters or share quotas across replicas with standalone or clustered Redis or Valkey.

This independent community plugin supports the five [Hive Gateway directive arguments](https://the-guild.dev/graphql/hive/docs/gateway/other-features/security/rate-limiting). It targets **Hive Router 0.4.0**. Router [compiles Rust plugins into its binary](https://the-guild.dev/graphql/hive/docs/router/customizations/plugin-system/usage), so you need the included binary or your own custom build. The stock Router image cannot load the plugin from YAML alone.

**Before 1.0, even patch releases may break compatibility.** Review the [changelog](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/CHANGELOG.md) before upgrading. Pin an exact version if you need to review each update.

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
npm ci --ignore-scripts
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
  charge: String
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
| `charge` | `"always"` | `"errors"` counts only selections that fail. See [counting only failures](#counting-only-failures). |

`charge` extends the Hive Gateway directive. The other five arguments match it.

#### Counting only failures

Use `charge: "errors"` to limit failed attempts, such as wrong passwords, without limiting successful ones:

```graphql
login(user: String!, password: String!): Session
  @rateLimit(max: 5, window: "15m", identityArgs: ["user"], charge: "errors")
```

The charge is reserved before execution, so parallel attempts cannot outrun the limit. After execution it is refunded unless the response has a GraphQL error at, above or below that selection's path, or an error without a path. A request that never reaches execution, for example because planning or authorization fails, keeps its charge. A resolver that reports failure in its data, such as `{ ok: false }`, counts as a success: return a GraphQL error instead. Subscriptions always keep their charge.

```mermaid
sequenceDiagram
    participant C as Client
    participant R as Router
    participant S as Counters
    participant G as Subgraph
    C->>R: login(user: "ada", password: "…")
    R->>S: Charge 1 unit to Mutation.login, user = ada
    S-->>R: Admitted, charged at time T
    R->>G: Execute
    G-->>R: Response
    alt Error at, above or below the login path
        Note over R,S: The charge stays
    else No error near the login path
        R->>S: Give back 1 unit from the slot of time T
    end
    R-->>C: Response
```

### 2. Enable the plugin

Add this section to your Router YAML and run the custom binary with your usual supergraph source.

```yaml
plugins:
  rate_limit:
    enabled: true
    config:
      require_rules: true
      max_buckets: 100000
      max_operation_buckets: 100
      max_caller_buckets: 1000
      # trusted_proxies: [10.0.0.0/8]
      # ipv6_prefix: 64
      # identity_claims: [org_id]
```

- **Caller identity** defaults to the verified JWT issuer and subject, then the client IP. If neither is available, callers share an anonymous bucket. Set `identity_claims` to identify JWT callers by other claims instead, such as `[org_id]` for a quota per tenant. Use dots for nested claims, such as `org.id`. A token missing any listed claim falls back to its subject. IPv6 clients share one bucket per `/64`, because one host usually controls a whole prefix. Change this with `ipv6_prefix`, from 1 to 128.
- **Proxies.** By default the client IP is the direct HTTP peer, so behind a load balancer all callers share its address. List the load balancer networks in `trusted_proxies`, as CIDR ranges or single addresses. The Router then reads `X-Forwarded-For` from the right, skipping trusted hops, and uses the first address it does not trust. Entries a client adds to the left are ignored. An unreadable entry stops at the last trusted hop. Forwarded headers are never read from untrusted peers.
- **Trusted headers** are opt-in. Set `identity_header: x-authenticated-user` to identify callers by that header first. Without it, a caller falls back to the JWT, then the client IP. Only use a header that trusted infrastructure sets or validates.
- **Bounded keys.** A caller controls how many buckets it creates, for example by varying `identityArgs` values or aliases. An operation addressing more than `max_operation_buckets` distinct buckets (default 100) gets HTTP 400 with `RATE_LIMIT_TOO_MANY_BUCKETS`. Repeated fields in one bucket count once. A caller holding `max_caller_buckets` live buckets (default 1,000) gets HTTP 429 with `RATE_LIMITED` for operations needing new ones, until some expire. Both limits apply to memory and Redis. Callers that share an identity, such as the anonymous bucket, share the caller limit.
- **Schema reloads** compile and validate the new rules before use. An invalid reload keeps the previous schema. On an invalid first load, Router stays unready. `require_rules: true` also rejects a graph with no rules, from directives or YAML. Its default is false.
- **Memory** is shared across workers in one process and resets on restart. It is split into shards by caller, so concurrent callers rarely wait for each other. `max_buckets` (default 100,000) caps the live buckets across all callers. At capacity, requests needing a new bucket receive HTTP 503, and the Router logs a warning at most every 10 seconds. Active quotas are never silently evicted. Watch `hive.rate_limit.buckets.usage` against `hive.rate_limit.buckets.limit` to see it filling up, as described under [Metrics](#metrics). Size `max_buckets` well above `max_caller_buckets` so that no single caller can reach it.
- **Precision.** Each bucket groups its charges into slots of 1/64 of the window, which keeps its size fixed however busy it is. A charge expires between one window and one window plus 1/64 after it was made, so limits can be up to 1.6% stricter than the window, never looser.

#### Rules in Router YAML

Rules in YAML use the directive's arguments in snake case. They apply without recomposing subgraphs and take precedence over a directive on the same field. A rule for a field the schema doesn't have fails the schema load, like an invalid directive.

```yaml
      rules:
        - field: Query.search
          max: 30
          window: 1m
        - field: Mutation.login
          max: 5
          window: 15m
          identity_args: [user]
          charge: errors
      # Every operation of a caller, protected fields or not.
      global:
        max: 1000
        window: 1m
      # Exempt trusted callers from every limit.
      bypass:
        networks: [10.20.0.0/16]
        scopes: [ratelimit:bypass]
        claims: { role: admin }
```

The `global` rule takes `max`, `window`, `message` and `charge`, and its errors have no `field` extension. `bypass` matches the client IP after `trusted_proxies`, a verified JWT scope from the `scope` or `scopes` claim, or a claim equal to the given value. A list claim matches if it contains the value.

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
| `standalone` (default) | One writable endpoint without slot restrictions | Connects directly. |
| `cluster` | The service exposes the Redis Cluster API | Discovers primaries from a seed URL, routes by slot and follows redirects. |
| `proxy` | The service routes requests behind one endpoint and enforces slot restrictions | Uses the same tagged keys as cluster mode without requesting topology. |

**No separate Lua installation is needed.** The Router sends an [embedded script](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/src/window.lua) to Redis or Valkey. It uses server time to expire old charges, checks every bucket and charges the whole operation only if it fits. In cluster and proxy modes the keys use a [hash tag](https://redis.io/docs/latest/operate/oss_and_stack/reference/cluster-spec/#hash-tags) derived from the caller and prefix. This keeps one caller's fields and arguments in one slot for atomic checks while distributing callers across shards. A shared anonymous identity can concentrate traffic on one shard.

Each caller has one index key, and each bucket has two keys:

| Key | Type | Contents |
| --- | --- | --- |
| `<prefix>:{<caller tag>}:caller` | Sorted set | The caller's live buckets, scored by expiry. Enforces `max_caller_buckets`. |
| `<prefix>:{<caller tag>}:<bucket>:events` | Sorted set | The bucket's slot start times, scored by slot expiry. |
| `<prefix>:{<caller tag>}:<bucket>:counts` | Hash | Units charged per slot, plus a running `total`. |

Every key has a TTL that matches its last slot's expiry, so Redis removes idle buckets.

Use the same unique `prefix` per graph and environment across all replicas, without braces. Every mode uses the same keys. `max_buckets` applies only to memory, including the `local` fallback below.

When Redis reports a bucket full, the Router remembers that locally until the bucket's oldest slot expires and rejects that caller's further attempts without a round trip. Rules with `charge: errors` are not remembered, since refunds can free their quota early.

Set `redis.on_error` to choose what protected operations do while Redis is unreachable or times out:

| `on_error` | Behavior |
| --- | --- |
| `deny` (default) | HTTP 503 with `RATE_LIMIT_UNAVAILABLE`. |
| `local` | Limits each Router separately in memory, sized by `max_buckets`, until Redis recovers. With N replicas, callers can get up to N times their quota. |
| `allow` | Admits them without limits. |

After a failure the Router skips Redis for 250ms, doubling up to 10s while it keeps failing, so requests take the fallback at once instead of each waiting for `timeout_ms`. It logs one warning when Redis becomes unavailable and one message when it recovers.

#### Managed Redis and Valkey

These settings follow the providers' documented protocols. CI tests real Redis and Valkey clusters with TLS and restricted users. It simulates a slot-enforcing proxy by blocking discovery on a single node. The hosted services have not been tested directly.

| Service | Mode and endpoint |
| --- | --- |
| Google Cloud [Memorystore for Valkey with cluster mode disabled](https://docs.cloud.google.com/memorystore/docs/valkey/cluster-mode-enabled-and-disabled) | `standalone` with the primary endpoint |
| Google Cloud [Memorystore for Redis Cluster](https://docs.cloud.google.com/memorystore/docs/cluster/general-best-practices) or [Valkey with cluster mode enabled](https://docs.cloud.google.com/memorystore/docs/valkey/cluster-mode-enabled-and-disabled) | `cluster` with the discovery endpoint |
| [Azure Managed Redis](https://learn.microsoft.com/azure/redis/choose-clustering-policy) | OSS clustering uses `cluster`, Enterprise uses `proxy`, Non-clustered uses `standalone`. Start on port 10000. |
| [AWS ElastiCache](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/wwe-troubleshooting.html) | `cluster` for Serverless or the configuration endpoint with cluster mode enabled. Use `standalone` for the cluster-mode-disabled primary. |
| [Amazon MemoryDB](https://docs.aws.amazon.com/memorydb/latest/devguide/nodes-connecting.html) | `cluster` with the cluster endpoint |

- **Version.** Use Redis 5 or later, or any Valkey release. The script reads the server clock before writing, which needs effects replication.
- **Network and TLS.** Use `rediss://` for TLS. The default trust store is the system's. Set `ca_cert_path` to a PEM CA bundle for a private CA, such as a [Memorystore instance CA](https://docs.cloud.google.com/memorystore/docs/valkey/manage-in-transit-encryption). In cluster mode the Router needs network access to every discovered node and a certificate valid for each advertised hostname or IP. Use database 0.
- **Authentication.** The URL and CA bundle are read at startup. Restart the Router when rotating a static password, access key or CA file. Use `redis.auth` below for automatic token management.
- **Permissions.** Allow access to `<prefix>:*`, connection setup, `PING`, `EVALSHA`, `EVAL`, `TIME`, `EXISTS`, `HGET`, `HSET`, `HDEL`, `HINCRBY`, `DEL`, `ZADD`, `ZREM`, `ZRANGE`, `ZSCORE`, `ZCARD`, `ZRANGEBYSCORE`, `ZREMRANGEBYSCORE`, `PEXPIRE` and `PTTL`. Every mode runs `EVAL` on the owning shard after a script cache miss. Cluster mode also needs `CLUSTER SLOTS` and `ASKING`.
- **Capacity.** Reserve enough space and use `noeviction` where available. Eviction or failover can lose active counters. A bucket that loses one of its two keys starts afresh instead of failing requests. [ElastiCache Serverless](https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/RedisConfiguration.html) has a fixed `volatile-lru` policy. Use a node-based cache with `noeviction` if early eviction is unacceptable.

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

## How limits work

### A request's path

The plugin decides before any subgraph runs. A rejected operation spends no quota, and no part of it executes.

```mermaid
flowchart TD
    REQ([Request]) --> DD{"Router deduplication on, and a limited<br>field name or a global rule applies?"}
    DD -- yes --> PART["Give the request its own<br>deduplication partition"]
    DD -- no --> BY
    PART --> BY{"Caller matches bypass?"}
    BY -- yes --> EXEC
    BY -- no --> ID["Identify the caller: trusted header,<br>then verified JWT, then client IP"]
    ID --> PLAN["Plan: map each limited selection<br>to a bucket and a cost"]
    PLAN -- "no limited selections" --> EXEC
    PLAN -- "over max_operation_buckets" --> E400[["400 RATE_LIMIT_TOO_MANY_BUCKETS"]]
    PLAN --> CHECK{"Check and charge<br>every bucket at once"}
    CHECK -- "a bucket is full, or the caller<br>holds max_caller_buckets" --> E429[["429 RATE_LIMITED"]]
    CHECK -- "storage unavailable or full" --> E503[["503 RATE_LIMIT_UNAVAILABLE"]]
    CHECK -- "everything fits" --> EXEC([Execute])
    EXEC --> REF{"Any charge: errors rules?"}
    REF -- yes --> GIVE["Refund the selections<br>that had no errors"]
```

### From selections to buckets

A bucket is one counter. Its key combines the caller, the rule's field and window, and the values of its `identityArgs`. Selections that share a key add their costs to one charge. Another caller sending the same operation uses different buckets.

With the rules from the example at the top, and a `global` rule from [Router YAML](#rules-in-router-yaml), this operation charges four buckets:

```graphql
{
  a: product(id: 1) { id }
  b: product(id: 1) { id }
  c: product(id: 2) { id }
  search(query: "shoes")
}
```

```mermaid
flowchart LR
    subgraph Selections
        A["a: product(id: 1)"]
        B["b: product(id: 1)"]
        C["c: product(id: 2)"]
        S["search"]
        OP["the operation"]
    end
    subgraph buckets ["Buckets of caller ada"]
        P1["Query.product, id = 1<br>cost 2 of 10 per minute"]
        P2["Query.product, id = 2<br>cost 1 of 10 per minute"]
        SR["Query.search<br>cost 1 of 30 per minute"]
        GL["global<br>cost 1 of 1000 per minute"]
    end
    A --> P1
    B --> P1
    C --> P2
    S --> SR
    OP --> GL
```

`arrayLengthField` sets the cost of a selection to the length of its list. The `global` rule charges every operation once, whether or not it selects a limited field.

### Sliding windows in slots

A bucket doesn't store every request. It adds charges up in slots of 1/64 of the window and keeps a running total. A slot counts until it ends plus one window. Then it drops out of the total and its quota comes back.

```text
Query.search with max 2 and window 60s: slots are 60,000 / 64 = 937 ms long

0s     0.937s                                                  60.937s   61s
├──────┤ slot 0: charges at 0.2s and 0.5s, total 2
├──────┴──────────────── slot 0 counts ────────────────────────┤
                          ▲                                              ▲
                          30s: 2 + 1 > 2, denied with 429                61s: slot 0 has expired,
                                                                         total 0, admitted
```

Expired slots are removed whenever their bucket is checked. Buckets with no live slots are removed entirely, so idle callers use no storage.

### Checking and charging

Each check is atomic. In Redis it is one Lua script, and in memory it holds the lock of the caller's shard. Concurrent requests from the same caller can't both take the last unit. With Redis this holds across Router replicas too.

```mermaid
flowchart TD
    START(["Charges for one operation"]) --> NEXT["Next bucket: drop expired slots,<br>read the total"]
    NEXT --> FIT{"total + cost > max?"}
    FIT -- yes --> DENY[["Deny and charge nothing"]]
    FIT -- "no, more buckets" --> NEXT
    FIT -- "no, last bucket" --> CAP{"caller's live buckets<br>+ new buckets > max_caller_buckets?"}
    CAP -- yes --> DENY
    CAP -- no --> ADD["Add each cost to the current slot<br>of its bucket"]
    ADD --> ADMIT(["Admit"])
```

In memory, new buckets also need room under `max_buckets`. Without it, the request gets HTTP 503.

## What counts as a call?

- The [analysis hook](https://the-guild.dev/graphql/hive/docs/router/customizations/plugin-system/hooks#on_graphql_analysis) checks the selected, normalized operation. It handles variables, defaults, fragments and `@skip` / `@include`. Distinct aliases cost separately against the same bucket. Selections merged by Router count once.
- **The entire operation must fit.** A quota rejection stops sibling fields too and spends no quota. An admitted request still counts if later authorization, planning or execution fails, unless its rule uses `charge: errors` and execution succeeds.
- Fields are charged per selection, independent of how many rows a resolver returns. Subscription setup counts once. Before execution, the plugin can't know which type an interface field will return, so it assumes any of them. A selection on an interface charges the rules of every type that implements it, including through other interfaces. A selection on an object type also charges the rules of its interfaces.
- With request deduplication enabled, documents mentioning protected field names, or every document under a `global` rule, get separate partitions. This keeps simultaneous callers from sharing an admission decision.
- Use Router's configured supergraph. If a request uses a schema that the plugin never saw loaded, the plugin rejects it with HTTP 503. The supported directive name is `@rateLimit`. Gateway's JavaScript callbacks and wildcard configuration are outside the scope of this plugin.

## Metrics

The plugin records OpenTelemetry metrics through Router's own [metrics exporters](https://the-guild.dev/graphql/hive/docs/router/observability/metrics). Configure `telemetry.metrics` for OTLP or Prometheus and they appear next to Router's metrics, under the instrumentation scope `hive-ratelimit-plugin`. Without an exporter they cost next to nothing.

```yaml
telemetry:
  metrics:
    exporters:
      - kind: prometheus
        path: /metrics
```

| Metric | Type | Attributes | What it counts |
| --- | --- | --- | --- |
| `hive.rate_limit.decisions_total` | counter | `outcome`, and `field` when limited | Operations checked against a rule, by `outcome`: `admitted`, `bypassed` (every operation of a bypassed caller), `limited` (429, a bucket is full), `caller_buckets` (429, `max_caller_buckets`), `too_many_buckets` (400) or `unavailable` (503). `field` is the full rule's `Type.field`, or `*` for `global`. |
| `hive.rate_limit.refunds_total` | counter | | Units given back by `charge: errors` rules after a selection succeeded. |
| `hive.rate_limit.buckets.usage` | gauge | `store`: `memory` or `local_fallback` | Live buckets in this Router's memory. |
| `hive.rate_limit.buckets.limit` | gauge | `store` | `max_buckets`. Alert well before usage reaches it. |
| `hive.rate_limit.redis.duration` | histogram, seconds | `script` (`check` or `refund`) and `result` (`ok`, `error` or `timeout`) | Redis script calls. |
| `hive.rate_limit.redis.cached_denials_total` | counter | | Rejections answered from the local cache of full buckets, without Redis. |
| `hive.rate_limit.redis.fallbacks_total` | counter | `on_error` | Operations decided by `redis.on_error` while Redis failed. |
| `hive.rate_limit.redis.up` | gauge | | 1 while Redis answers, 0 while the fallback decides. |

Prometheus names replace dots with underscores and add the unit, such as `hive_rate_limit_redis_duration_seconds`. Attribute values come from the schema and configuration, never from callers or arguments, so the number of series stays bounded. Histogram buckets follow Router's `instrumentation.common.histogram.seconds`. Its default starts at 5ms, so add smaller buckets to see typical Redis latency. Router's `instrumentation.instruments` setting only accepts Router's own metrics. A Router embedded in another server doesn't export plugin metrics unless that server installs a global OpenTelemetry meter provider.

## Embed in a custom Router

```toml
[dependencies]
hive-router = "=0.4.0"
hive-ratelimit-plugin = { version = "=0.2.0", features = ["redis"] }
```

```rust
use hive_ratelimit_plugin::RateLimitPlugin;
use hive_router::PluginRegistry;

let plugins = PluginRegistry::new().register::<RateLimitPlugin>();
```

Pass the registry to your Router entry point. See the [complete binary](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/src/main.rs) and [Rust API docs](https://docs.rs/hive-ratelimit-plugin).

## Development

From a checkout, run `./scripts/test` for Rust and local HTTP tests without Docker. Run `./scripts/test cluster` for the TLS cluster, proxy and cloud authentication tests. Run `./scripts/test full` for feature isolation, linting, docs, Rust tests, a release build, Redis integration and the crates.io dry run. Cluster tests use Docker, OpenSSL and local identity fixtures. They need no cloud accounts.

Property tests check the memory store and the Redis script against a simple reference model of the window rules, using generated sequences of charges, refunds and clock steps. Run `cargo bench` to time the memory store under contention and a whole Router request the plugin rejects.

See [CONTRIBUTING.md](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/CONTRIBUTING.md) for individual commands and the release process. Contributions are welcome under the [MIT license](https://github.com/davidweterings/hive-ratelimit-plugin/blob/main/LICENSE).
