# Contributing

Issues and pull requests are welcome. For a behavior change, include a small schema, the operation, and the expected response. Remove real tokens, caller identifiers and private schemas from examples.

## Run the checks

Use Rustup with the checked-in toolchain, CMake, a native C/C++ toolchain, Python 3, Node.js 22+ and npm. Run these commands from the repository root. The first build compiles Hive Router and may take several minutes.

Development, tests and release builds use the same Rust toolchain as the pinned Hive Router release. When upgrading Router, check its tagged `rust-toolchain.toml` and update ours to match. The minimum compiler for consumers is declared separately in `Cargo.toml`. CI also checks that minimum with `cargo +1.98.0 check --locked --all-targets --all-features`. If you change the minimum, update the `msrv` job in `.github/workflows/ci.yml` and the installation instructions.

| Command | What it exercises |
| --- | --- |
| `./scripts/test` | Rust tests for both feature configurations and a local HTTP run without Docker |
| `./scripts/test unit` | Sliding-window math, directive validation, the embedded Router and Rust documentation examples |
| `./scripts/test check` | Formatting, SDK isolation, Clippy for default, Redis, individual providers and all features, and Rust-only API docs with warnings denied |
| `./scripts/test e2e` | A real local subgraph and Router with memory storage, including JWT verification and reloads |
| `./scripts/test redis` | The optimized Redis-enabled binary, including concurrent traffic across two Router processes and a connection failure |
| `./scripts/test cluster` | Three TLS primaries, a slot-enforcing endpoint with topology discovery blocked, and local cloud authentication tests |
| `./scripts/test full` | All static checks and Rust tests, release HTTP tests for memory and all Redis modes, and a crates.io dry run |
| `./scripts/package-check` | Archive contents and compilation of the unpacked crate with all features |

For a fast edit loop use `cargo test --locked --lib` or narrow the filter, for example `cargo test --locked store::tests`. The Redis script tests, including `shared::tests::script_matches_the_model`, run when `TEST_REDIS_URL` points at a disposable Redis. `./scripts/test redis` provides one. Run `cargo bench` for throughput, and compare against `main` before merging changes to the hot path. Run `cargo fmt --all` before committing. After changing the example SDL, run `npm --prefix examples ci --ignore-scripts` and `npm --prefix examples run compose`. Commit both GraphQL files. Tests reject a stale generated supergraph.

The HTTP suite installs locked demo dependencies, assigns ephemeral loopback ports and runs each Router with its own temporary config. To test an existing build, set `ROUTER_BINARY` to its absolute path. The full cluster suite needs a build with `cloud-auth`. By default, Redis tests use disposable Docker containers. The cluster suite also needs OpenSSL 1.1.1 or later. It generates a temporary CA, checks that an untrusted certificate fails closed, and verifies that the rate limiter writes to all three primaries with restricted privileges. To test Valkey locally, run `TEST_REDIS_IMAGE=valkey/valkey:8.0@sha256:c09bb4e75c4e5eef48b288b897055a0f93d8e3b693d1c85eb337f84243f612b2 ./scripts/test cluster`.

Update image digests in CI and the test scripts together. To refresh a pin, run `docker buildx imagetools inspect` on the tagged image and use the top-level multi-platform digest. Custom `TEST_REDIS_IMAGE` values must include an `@sha256:` digest. Run `pinact run --verify-comment` after editing GitHub Actions. CI checks for full commit SHAs offline.

The cloud tests use synthetic AWS credentials and loopback Azure and Google metadata endpoints. The Router child process gets an isolated home directory and an explicit environment. No cloud account is required. The tests verify SigV4 against independent botocore fixtures, check failed IAM logins for leaks, observe Entra renewal on one live socket, and force a reconnect after Google refreshes a token. The key store and TLS connections use real Redis or Valkey. The hosted services themselves are outside CI.

Run `python3 scripts/check-features.py` to inspect the normal and build dependencies without compiling. The default build must omit Redis and all three cloud SDKs. The `redis` build must omit the SDKs. Each provider feature adds just its SDK. Keep that isolation when adding dependencies.

To check a managed service, set `TEST_REDIS_URL` through your secret manager to the URL of an isolated Redis or Valkey test endpoint. Set `TEST_REDIS_MODE` to `standalone`, `cluster` or `proxy` and optionally set `TEST_REDIS_CA_CERT` to a PEM file path. Run `./scripts/test redis`. This path needs no Docker. The test user must have access to `test-*`. The suite creates a random prefix, only writes expiring test keys and simulates an outage using a separate, unreachable loopback port. Never point it at production.

CI runs the same checks on pushes to main and pull requests. It tests the release binary with Redis and Valkey in all three modes and archives the tested Linux x86-64 build. Download it from the Actions run and check `sha256sum -c SHA256SUMS` before extracting it. Release builds include all cloud providers, which remain inactive until configured.

Hive Router uses npm at build time for its default Hive Laboratory explorer. The `graphiql` feature forwards Router's GraphiQL option so environments such as docs.rs can build with Rust tooling alone. The docs check runs with npm deliberately unavailable. Keep it ahead of the other all-feature builds so a clean runner exercises dependency build scripts.

## Changelog entries

Install [Changie](https://github.com/miniscruff/changie) with `go install github.com/miniscruff/changie@v1.27.0` or `brew install changie`. Run `changie new` and commit the resulting YAML file in `.changes/unreleased/`. Describe what users will notice. Maintainers can label maintenance PRs `skip-changelog` to waive the entry. CI still checks the generated changelog and crate version.

Before 1.0, any release may break compatibility, including a patch. Choose **Breaking Changes** and include the upgrade steps in the entry. For example, explain how to rename a setting or whether quotas reset. This category never requires a major version bump during 0.x.

## Release process for maintainers

The crate and binary share the version in `Cargo.toml`. Keep `hive-router` pinned and update the README compatibility statement when changing it. Changes to the caller key, cost, failure behavior or default storage can affect existing quotas. Include these changes in the release notes.

1. Choose the exact release version and update `Cargo.toml`, `Cargo.lock` and the README example. Run `changie batch v0.2.1 --allow-no-changes=false` with the chosen version. Review the resulting `.changes/v0.2.1.md` and run `changie merge`. Commit the version file, fragment deletions and generated `CHANGELOG.md` together.
2. Run `RELEASE_VERSION=0.2.1 ./scripts/check-changelog` with the chosen version, run `./scripts/test full` and review `cargo package --list --locked`. Merge the release commit into main.
3. Run [Release](https://github.com/davidweterings/hive-ratelimit-plugin/actions/workflows/release.yml) from GitHub Actions on main with the exact crate version, without a leading `v`. The workflow checks the version, rejects unbatched entries, runs CI and uses the version file as the GitHub release notes.
4. Verify the crate, generated API docs and GitHub release. If publication succeeded but uploading the GitHub release failed, use the tested artifacts from that workflow run to finish the GitHub release at the same commit. A published crate version cannot be overwritten.

[Trusted Publishing](https://crates.io/docs/trusted-publishing) is configured for `davidweterings/hive-ratelimit-plugin`, workflow `release.yml` and GitHub environment `crates-io`. The environment allows deployments from `main` only. Only the publish job can request an OIDC identity token, which it exchanges for a short-lived crates.io credential. No long-lived registry token belongs in GitHub. Update the crate's publisher settings before renaming the repository, workflow or environment.

By contributing you agree to license your contribution under the project's [MIT license](LICENSE).
