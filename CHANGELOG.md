# Changelog

Before 1.0, any release may introduce breaking changes, including patch releases.
Read **Breaking Changes** for upgrade instructions before deploying a new version.

## v0.2.0 - 2026-12-15

### Breaking Changes

- Replace `max_events` with `max_buckets`. Size it for distinct live buckets. Review the new defaults of 100 distinct buckets per operation and 1,000 per caller. Exceeding these limits can return HTTP 400 and 429 respectively.
- IPv6 callers now share a quota per /64 by default. Set `ipv6_prefix: 128` for per-address quotas. A missing identity header now falls back to the verified JWT before the client IP.
- Review Redis and Valkey ACLs before upgrading. All modes need `EVAL` on cache misses. Add `EXISTS`, `ZREM`, `ZRANGE`, `ZSCORE`, `ZCARD` and `PTTL` to restricted users. Use a fresh prefix when switching counter formats and plan for a quota reset.

### Added

- Use `charge: "errors"` to reserve quota before execution and refund successful selections.
- Configure field rules, global limits and bypasses in Router YAML. Identify callers using JWT claims or trusted proxy networks.
- Select local limits or unrestricted access during Redis outages with `redis.on_error`. The default still rejects protected requests with HTTP 503.
- Monitor decisions, refunds, bucket usage and Redis health through Router’s OpenTelemetry exporters.

### Changed

- Sliding windows group charges into 64 time slots. A charge can remain active for up to 1/64 of a window beyond its nominal expiry.

## v0.1.3 - 2026-12-15

### Added

- Authenticate to Redis or Valkey with AWS IAM, Azure Entra or Google Cloud IAM. Enable `aws-iam`, `azure-entra` or `gcp-iam` individually, or use `cloud-auth` for all three.
- Configure `redis.auth` with a credential-free `rediss://` URL to use short-lived credentials.

## v0.1.2 - 2026-12-15

### Added

- Set `redis.mode` to `cluster` for shard discovery or `proxy` for a single endpoint that enforces hash slots. Standalone remains the default.
- Trust a private certificate authority with `redis.ca_cert_path` on a `rediss://` endpoint.

## v0.1.1 - 2026-12-15

### Added

- Enable the `graphiql` feature to build without npm. The default explorer remains Hive Laboratory.
- Build the crate documentation on docs.rs with all features enabled.

## v0.1.0 - 2026-12-15

### Added

- Enforce field-level `@rateLimit` directives in Hive Router before subgraph execution. Group quotas by caller and argument values, weight list inputs by length and customize denial messages.
- Use sliding windows in memory or share counters across replicas with Redis or Valkey.
- Run the bundled Router binary or register the plugin in a custom Rust build.
