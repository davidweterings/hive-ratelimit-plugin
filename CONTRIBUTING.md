# Contributing

Issues and pull requests are welcome. For a behavior change, include a small schema, the operation, and the expected response. Remove real tokens, caller identifiers and private schemas from examples.

## Run the checks

Use Rustup with the checked-in toolchain, CMake, a native C/C++ toolchain, Node.js 22+ and npm. Run these commands from the repository root. The first build compiles Hive Router and may take several minutes.

Development, tests and release builds use the same Rust toolchain as the pinned Hive Router release. When upgrading Router, check its tagged `rust-toolchain.toml` and update ours to match. The minimum compiler for consumers is declared separately in `Cargo.toml`. CI also checks that minimum with `cargo +1.98.0 check --locked --all-targets --all-features`. If you change the minimum, update the `msrv` job in `.github/workflows/ci.yml` and the installation instructions.

| Command | What it exercises |
| --- | --- |
| `./scripts/test` | Rust tests for both feature configurations and a local HTTP run without Docker |
| `./scripts/test unit` | Sliding-window math, directive validation, the embedded Router and Rust documentation examples |
| `./scripts/test check` | Formatting, Clippy for the default and all-feature builds, and Rust-only API docs with warnings denied |
| `./scripts/test e2e` | A real local subgraph and Router with memory storage, including JWT verification and reloads |
| `./scripts/test redis` | The optimized Redis-enabled binary, including concurrent traffic across two Router processes and a connection failure |
| `./scripts/test cluster` | The same binary against three TLS primaries and a slot-enforcing endpoint with topology discovery blocked |
| `./scripts/test full` | All static checks and Rust tests, release HTTP tests for memory and all Redis modes, and a crates.io dry run |
| `./scripts/package-check` | Archive contents and compilation of the unpacked crate with all features |

For a fast edit loop use `cargo test --locked --lib` or narrow the filter, e.g. `cargo test --locked store::tests`. Run `cargo fmt --all` before committing. After changing the example SDL, run `npm --prefix examples ci` and `npm --prefix examples run compose`. Commit both GraphQL files. Tests reject a stale generated supergraph.

The HTTP suite installs locked demo dependencies, assigns ephemeral loopback ports and runs each Router with its own temporary config. To test an existing build, set `ROUTER_BINARY` to its absolute path. By default, Redis tests use disposable Docker containers. The cluster suite also needs OpenSSL 1.1.1 or later. It generates a temporary CA, checks that an untrusted certificate fails closed, and verifies that the rate limiter writes to all three primaries with restricted privileges. To test Valkey locally, run `TEST_REDIS_IMAGE=valkey/valkey:8.0 ./scripts/test cluster`.

To check a managed service, set `TEST_REDIS_URL` through your secret manager to the URL of an isolated Redis or Valkey test endpoint. Set `TEST_REDIS_MODE` to `standalone`, `cluster` or `proxy` and optionally set `TEST_REDIS_CA_CERT` to a PEM file path. Run `./scripts/test redis`. This path needs no Docker. The test user must have access to `test-*`. The suite creates a random prefix, only writes expiring test keys and simulates an outage using a separate, unreachable loopback port. Never point it at production.

CI runs the same checks on pushes to main and pull requests. It tests the release binary with Redis and Valkey in all three modes and archives the tested Linux x86-64 build. Download it from the Actions run and check `sha256sum -c SHA256SUMS` before extracting it. Release builds include Redis support, which remains inactive until configured.

Hive Router uses npm at build time for its default Hive Laboratory explorer. The `graphiql` feature forwards Router's GraphiQL option so environments such as docs.rs can build with Rust tooling alone. The docs check runs with npm deliberately unavailable. Keep it ahead of the other all-feature builds so a clean runner exercises dependency build scripts.

## Release process for maintainers

The crate and binary share the version in `Cargo.toml`. Keep `hive-router` pinned and update the README compatibility statement when changing it. Changes to the caller key, cost, failure behavior or default storage can affect existing quotas. Include these changes in the release notes.

1. Update the version, refresh `Cargo.lock`, run `./scripts/test full` and review `cargo package --list --locked`. Merge the release commit into main.
2. Before the first automated release, register the repository in the crate's [Trusted Publishing settings](https://crates.io/docs/trusted-publishing). Set the owner to `davidweterings`, repository to `hive-ratelimit-plugin`, workflow to `release.yml` and environment to `crates-io`. No long-lived registry token belongs in GitHub.
3. Run **Release** from GitHub Actions on main with the exact crate version, without a leading `v`. The workflow checks the version, runs CI at the selected commit and obtains a temporary crates.io credential. Only the publish job requests an identity token.
4. Verify the crate, generated API docs and GitHub release. If publication succeeded but uploading the GitHub release failed, use the tested artifacts from that workflow run to finish the GitHub release at the same commit. A published crate version cannot be overwritten.

The initial crates.io release requires a local authenticated `cargo publish --locked`. See [Cargo publishing](https://doc.rust-lang.org/cargo/reference/publishing.html).

By contributing you agree to license your contribution under the project's [MIT license](LICENSE).
