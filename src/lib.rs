//! Field-level rate limiting for [Hive Router].
//!
//! This crate provides [`RateLimitPlugin`], a Hive Router plugin that limits
//! how often each caller can request a GraphQL field. Limits come from
//! `@rateLimit` directives in your subgraph schemas or from rules in Router
//! YAML. The plugin checks every operation after Router validates it and
//! before any subgraph is called. If one field in the operation is over its
//! limit, the whole operation is rejected with HTTP 429 and spends no quota.
//!
//! Each limit counts requests in a sliding window, such as 30 per minute. A
//! counter for one rule and one caller is called a *bucket*. Buckets live in
//! the Router's memory by default. With the `redis` feature they can live in
//! Redis or Valkey instead, so that all Router replicas share one quota.
//!
//! # Usage
//!
//! Hive Router compiles plugins into its binary, so the stock Router cannot
//! load this plugin. Install the bundled `hive-router-ratelimit` binary, or
//! register the plugin in your own Router build. Depend on the same
//! `hive-router` version as this crate.
//!
//! ```
//! use hive_ratelimit_plugin::RateLimitPlugin;
//! use hive_router::PluginRegistry;
//!
//! let plugins = PluginRegistry::new().register::<RateLimitPlugin>();
//! ```
//!
//! Enable the plugin in Router YAML:
//!
//! ```yaml
//! plugins:
//!   rate_limit:
//!     enabled: true
//! ```
//!
//! Then add `@rateLimit` to fields in your subgraph schemas and compose the
//! directive into the supergraph, or list fields under `rules` in YAML.
//! [`Config`] describes every option. The [setup guide] explains Federation
//! composition, caller identity and Redis storage in detail.
//!
//! # Cargo features
//!
//! No feature is enabled by default. Without features, counters are kept in
//! memory.
//!
//! | Feature | Adds |
//! | --- | --- |
//! | `redis` | Shared counters in Redis or Valkey, as a single server, a cluster or behind a proxy. |
//! | `aws-iam` | `redis`, and IAM authentication for Amazon ElastiCache and MemoryDB. |
//! | `azure-entra` | `redis`, and Microsoft Entra authentication for Azure Managed Redis. |
//! | `gcp-iam` | `redis`, and IAM authentication for Google Cloud Memorystore. |
//! | `cloud-auth` | All three cloud features. Choose one at runtime with `redis.auth.provider`. |
//! | `graphiql` | Router's GraphiQL explorer in place of Hive Laboratory, so the build doesn't need npm. |
//!
//! Cloud authentication only works over verified TLS, with a `rediss://` URL.
//!
//! # Metrics
//!
//! The plugin records its decisions, bucket usage and Redis health as
//! OpenTelemetry metrics. They are exported by the `telemetry.metrics`
//! exporters configured in Router. See the [metrics reference] for the list.
//!
//! [Hive Router]: https://the-guild.dev/graphql/hive/docs/router
//! [setup guide]: https://github.com/davidweterings/hive-ratelimit-plugin#readme
//! [metrics reference]: https://github.com/davidweterings/hive-ratelimit-plugin#metrics
#![forbid(unsafe_code)]
mod client;
mod metrics;
mod operation;
mod schema;
#[cfg(feature = "redis")]
mod shared;
mod store;

use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        Arc, PoisonError, RwLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
};

use ipnet::IpNet;

use hive_router::{
    GraphQLError, PlanExecutionOutput, async_trait,
    executor::execution::client_request_details::JwtRequestDetails,
    http::{HeaderName, StatusCode},
    plugins::{
        hooks::{
            on_execute::{OnExecuteStartHookPayload, OnExecuteStartHookResult},
            on_graphql_analysis::{OnGraphqlAnalysisHookPayload, OnGraphqlAnalysisHookResult},
            on_graphql_validation::{
                OnGraphQLValidationStartHookPayload, OnGraphQLValidationStartHookResult,
            },
            on_http_request::{OnHttpRequestHookFuture, OnHttpRequestHookPayload},
            on_plugin_init::{OnPluginInitPayload, OnPluginInitResult},
            on_supergraph_load::{
                OnSupergraphLoadStartHookPayload, OnSupergraphLoadStartHookResult,
            },
        },
        plugin_trait::{
            EndHookPayload, FromGraphQLErrorToResponse, RouterPlugin, StartHookPayload,
        },
    },
    query_planner::{consumer_schema::ConsumerSchema, state::supergraph_state::OperationKind},
    sonic_rs::{JsonContainerTrait, JsonValueTrait, Value as Claim, json},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use metrics::Metrics;
use schema::{Policy, RuleConfig, Settings};
use store::{Denial, Key, Memory, Receipt, Store};

/// Plugin options, read from `plugins.rate_limit.config` in Router YAML.
///
/// Every option is optional. With none set, the plugin enforces the
/// `@rateLimit` directives in the supergraph and keeps counters in memory.
///
/// ```yaml
/// plugins:
///   rate_limit:
///     enabled: true
///     config:
///       require_rules: true
///       trusted_proxies: [10.0.0.0/8]
///       identity_claims: [org_id]
///       rules:
///         - field: Query.search
///           max: 30
///           window: 1m
///       global:
///         max: 1000
///         window: 1m
///       bypass:
///         scopes: [ratelimit:bypass]
/// ```
///
/// # Caller identity
///
/// Every caller has their own quota. The plugin identifies a caller by the
/// first of these that is available:
///
/// 1. **`identity_header`**: the value of this request header. Clients can
///    send any header, so only use one that trusted infrastructure sets.
/// 2. **A verified JWT**: its issuer and the claims in `identity_claims`, such
///    as `[org_id]` for one quota per tenant. Use dots for nested claims, such
///    as `org.id`. If `identity_claims` is empty, or the token lacks one of
///    the claims, the issuer and subject (`sub`) are used instead.
/// 3. **The client IP address.** Behind a load balancer, list its networks in
///    `trusted_proxies` so that the address is read from `X-Forwarded-For`.
///    IPv6 clients share one quota per `/64` network. Change the prefix
///    length with `ipv6_prefix`, from 1 to 128.
///
/// Callers with none of these share one anonymous quota.
///
/// # Rules
///
/// - **`rules`** limit fields from YAML, using the directive's arguments in
///   snake case plus `field: Type.field`. A rule replaces any directive on the
///   same field, so you can tune limits without recomposing subgraphs.
/// - **`global`** limits every operation of a caller, whatever it selects. It
///   accepts `max`, `window`, `message` and `charge`.
/// - **`bypass`** exempts callers from every limit. A caller is exempt if
///   their IP address is in one of the `networks`, their verified JWT has one
///   of the `scopes`, or one of their JWT claims equals the value given in
///   `claims`.
/// - **`require_rules`**, when `true`, fails any supergraph load that has no
///   rules from directives or YAML. Defaults to `false`.
///
/// # Storage limits
///
/// Callers can create new buckets, for example by varying the arguments
/// named in `identityArgs`. These options bound the storage they can use.
///
/// | Option | Default | Limits |
/// | --- | --- | --- |
/// | `max_buckets` | 100,000 | Buckets in memory, across all callers. When full, operations that need a new bucket get HTTP 503. |
/// | `max_operation_buckets` | 100 | Buckets one operation may use. Larger operations get HTTP 400. |
/// | `max_caller_buckets` | 1,000 | Buckets one caller may hold at once. Operations that need more get HTTP 429. |
///
/// `max_buckets` only applies to memory, including the `local` fallback
/// for Redis. The other two also apply to Redis.
///
/// # Redis
///
/// With the `redis` feature, set `redis` to share counters across Router
/// replicas. See [sharing counters across replicas] for its options.
///
/// [sharing counters across replicas]: https://github.com/davidweterings/hive-ratelimit-plugin#3-share-counters-across-replicas-optional
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    identity_header: Option<String>,
    identity_claims: Vec<String>,
    trusted_proxies: Vec<String>,
    ipv6_prefix: Option<u8>,
    require_rules: bool,
    max_buckets: Option<usize>,
    max_operation_buckets: Option<usize>,
    max_caller_buckets: Option<usize>,
    rules: Vec<RuleConfig>,
    global: Option<RuleConfig>,
    bypass: Bypass,
    #[cfg(feature = "redis")]
    redis: Option<shared::RedisConfig>,
}

/// The `bypass` options. A caller who matches any entry skips every limit.
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Bypass {
    /// Client networks, as CIDR ranges or single addresses.
    networks: Vec<String>,
    /// Verified JWT scopes, from the `scope` or `scopes` claim.
    scopes: Vec<String>,
    /// Verified JWT claims by dotted path, with the value they must equal.
    claims: HashMap<String, String>,
}

/// The client IP address after skipping trusted proxies. Stored in the
/// request context by the HTTP hook.
struct ClientIp(IpAddr);

/// Charges of `charge: errors` rules, kept in the request context from
/// analysis until execution ends. The execution hook takes them and refunds
/// every selection that succeeded.
struct ReservedCharges(Option<(Key, Receipt, operation::PendingRefunds)>);

/// The policy compiled for one supergraph, kept while requests may still
/// use that supergraph's schema.
struct Generation {
    schema: Weak<ConsumerSchema>,
    policy: Arc<Policy>,
}

/// The rate limiting plugin, named `rate_limit` in Router YAML.
///
/// Register it with [`hive_router::PluginRegistry`], as shown in the
/// [crate documentation](crate). Router builds the plugin from [`Config`] at
/// startup.
///
/// Each time Router loads a supergraph, the plugin compiles its `@rateLimit`
/// directives and YAML rules. A request is checked against the rules of the
/// supergraph it was validated with, so requests that are in flight during a
/// reload keep their original limits. All Router workers share one set of
/// counters, and each operation is charged as a single atomic step.
pub struct RateLimitPlugin {
    identity_header: Option<HeaderName>,
    identity_claims: Vec<String>,
    trusted_proxies: Vec<IpNet>,
    ipv6_prefix: u8,
    max_operation_buckets: usize,
    require_rules: bool,
    settings: Settings,
    bypass_networks: Vec<IpNet>,
    bypass_scopes: Vec<String>,
    bypass_claims: HashMap<String, String>,
    /// Policies of the supergraphs that requests may still be using.
    generations: RwLock<Vec<Generation>>,
    dedupe_enabled: bool,
    /// Gives each limited request its own inbound deduplication partition.
    next_dedupe_partition: AtomicU64,
    store: Arc<Store>,
    metrics: Arc<Metrics>,
    /// Keeps the observable gauges registered for the plugin's lifetime.
    _gauges: Vec<hive_router::opentelemetry::metrics::ObservableGauge<u64>>,
}

#[async_trait]
impl RouterPlugin for RateLimitPlugin {
    type Config = Config;

    fn plugin_name() -> &'static str {
        "rate_limit"
    }

    fn on_plugin_init(payload: OnPluginInitPayload<Self>) -> OnPluginInitResult<Self> {
        let config = payload.config()?;
        let identity_header = config.identity_header.map(|h| h.parse()).transpose()?;
        let networks = |list: &[String]| {
            list.iter()
                .map(|net| client::parse_network(net))
                .collect::<Result<Vec<_>, _>>()
        };
        let trusted_proxies = networks(&config.trusted_proxies)?;
        let bypass_networks = networks(&config.bypass.networks)?;
        let ipv6_prefix = config.ipv6_prefix.unwrap_or(64);
        if !(1..=128).contains(&ipv6_prefix) {
            return Err("ipv6_prefix must be between 1 and 128".into());
        }
        if config.identity_claims.iter().any(|c| c.is_empty()) {
            return Err("identity_claims must name claims".into());
        }
        let max_buckets = config.max_buckets.unwrap_or(100_000);
        let max_operation_buckets = config.max_operation_buckets.unwrap_or(100);
        let max_caller_buckets = config.max_caller_buckets.unwrap_or(1_000);
        if max_buckets == 0 || max_operation_buckets == 0 || max_caller_buckets == 0 {
            return Err(
                "max_buckets, max_operation_buckets and max_caller_buckets must be positive".into(),
            );
        }
        let settings = Settings {
            rules: config.rules,
            global: config.global,
        };
        settings.validate()?;
        let meter = hive_router::opentelemetry::global::meter_with_scope(metrics::scope());
        let metrics = Arc::new(Metrics::new(&meter));
        let memory = || Memory::new(max_buckets, max_caller_buckets);
        #[cfg(not(feature = "redis"))]
        let store = Store::Memory(memory());
        #[cfg(feature = "redis")]
        let store = match config.redis {
            None => Store::Memory(memory()),
            Some(redis) => {
                use shared::OnError;
                let on_error = redis.on_error;
                if config.max_buckets.is_some() && on_error != OnError::Local {
                    return Err(
                        "max_buckets only applies to memory, including redis.on_error: local"
                            .into(),
                    );
                }
                Store::Redis {
                    redis: Box::new(shared::Redis::new(
                        redis,
                        max_caller_buckets,
                        metrics.clone(),
                    )?),
                    fallback: match on_error {
                        OnError::Deny => store::Fallback::Deny,
                        OnError::Allow => store::Fallback::Allow,
                        OnError::Local => store::Fallback::Local(memory()),
                    },
                    breaker: Default::default(),
                }
            }
        };

        let dedupe_enabled = payload
            .router_config()
            .traffic_shaping
            .router
            .dedupe
            .enabled;
        let store = Arc::new(store);
        let gauges = Metrics::register_gauges(&meter, Arc::downgrade(&store));
        payload.initialize_plugin(Self {
            dedupe_enabled,
            identity_header,
            identity_claims: config.identity_claims,
            trusted_proxies,
            ipv6_prefix,
            max_operation_buckets,
            require_rules: config.require_rules,
            settings,
            bypass_networks,
            bypass_scopes: config.bypass.scopes,
            bypass_claims: config.bypass.claims,
            store,
            metrics,
            _gauges: gauges,
            generations: RwLock::default(),
            next_dedupe_partition: AtomicU64::new(0),
        })
    }

    fn on_supergraph_reload<'exec>(
        &'exec self,
        payload: OnSupergraphLoadStartHookPayload,
    ) -> OnSupergraphLoadStartHookResult<'exec> {
        payload.on_end(move |end| {
            let graph = &end.new_supergraph;
            // A failed compile ends the load, so Router keeps serving the
            // previous supergraph, or stays unready on the first load.
            let policy = match Policy::compile(&graph.supergraph_schema, &self.settings) {
                Ok(p) if self.require_rules && p.rule_count == 0 => {
                    return end.end_with_response(Err(GraphQLError::from(
                        "Expected @rateLimit directives or rules for the composed supergraph",
                    )));
                }
                Ok(p) => p,
                Err(message) => return end.end_with_response(Err(GraphQLError::from(message))),
            };
            hive_router::tracing::info!(
                rules = policy.rule_count,
                global = policy.global.is_some(),
                "Compiled rate limits"
            );
            let mut active = self
                .generations
                .write()
                .unwrap_or_else(PoisonError::into_inner);
            // Drop policies whose schema no request can reach any more.
            active.retain(|g| g.schema.strong_count() > 0);
            active.push(Generation {
                schema: Arc::downgrade(&graph.planner.consumer_schema),
                policy: Arc::new(policy),
            });
            end.proceed()
        })
    }

    fn on_http_request<'req>(
        &'req self,
        payload: OnHttpRequestHookPayload<'req>,
    ) -> OnHttpRequestHookFuture<'req> {
        Box::pin(async move {
            let request = &payload.router_http_request;
            if let Some(addr) = request.peer_addr() {
                let forwarded = request
                    .headers()
                    .get_all("x-forwarded-for")
                    .map(|v| v.to_str().ok())
                    .collect::<Vec<_>>();
                let ip = client::resolve(addr.ip(), forwarded.into_iter(), &self.trusted_proxies);
                payload.context.insert(ClientIp(ip));
            }
            payload.proceed()
        })
    }

    async fn on_graphql_validation<'exec>(
        &'exec self,
        payload: OnGraphQLValidationStartHookPayload<'exec>,
    ) -> OnGraphQLValidationStartHookResult<'exec> {
        // Find the policy by schema instance, not by SDL hash. A reload may
        // change only directives while older requests are still in flight.
        let schema = Arc::downgrade(&payload.schema);
        let policy = self
            .generations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|g| g.schema.ptr_eq(&schema))
            .map(|g| g.policy.clone());
        let Some(policy) = policy else {
            return payload
                .end_with_graphql_error(unavailable_error(), StatusCode::SERVICE_UNAVAILABLE);
        };
        if self.dedupe_enabled && policy.has_limits() && policy.may_limit(&payload.document) {
            // Router deduplicates identical requests before analysis. Each
            // limited request needs its own decision, so give it a partition.
            let partition = self.next_dedupe_partition.fetch_add(1, Ordering::Relaxed);
            payload.add_inbound_dedupe_partition(partition);
        }
        payload.context.insert(policy);
        payload.proceed()
    }

    async fn on_graphql_analysis<'exec>(
        &'exec self,
        payload: &mut OnGraphqlAnalysisHookPayload<'exec>,
    ) -> OnGraphqlAnalysisHookResult {
        let Some(policy) = payload.context.get_ref::<Arc<Policy>>().map(|p| p.clone()) else {
            return reject(unavailable_error(), StatusCode::SERVICE_UNAVAILABLE);
        };
        if !policy.has_limits() {
            return OnGraphqlAnalysisHookResult::Proceed;
        }
        if self.is_bypassed(payload) {
            self.metrics.record_decision("bypassed", None);
            return OnGraphqlAnalysisHookResult::Proceed;
        }
        let caller = self.caller_key(payload);
        let plan = match operation::plan(&policy, payload, caller, self.max_operation_buckets) {
            Ok(plan) => plan,
            Err(operation::Error::TooManyBuckets) => {
                self.metrics.record_decision("too_many_buckets", None);
                return reject(
                    GraphQLError::from_message_and_code(
                        "Operation uses too many distinct rate limits",
                        "RATE_LIMIT_TOO_MANY_BUCKETS",
                    ),
                    StatusCode::BAD_REQUEST,
                );
            }
            Err(operation::Error::Invalid(reason)) => {
                hive_router::tracing::error!(reason, "Rate limit analysis failed");
                self.metrics.record_decision("unavailable", None);
                return reject(unavailable_error(), StatusCode::SERVICE_UNAVAILABLE);
            }
        };
        if plan.charges.is_empty() {
            // The operation selects no limited field.
            return OnGraphqlAnalysisHookResult::Proceed;
        }
        let result = self.store.check(caller, &plan.charges).await;
        let (outcome, field) = match &result {
            Ok(_) => ("admitted", None),
            Err(Denial::Exceeded(i)) => {
                ("limited", Some(plan.charges[*i].rule.coordinate.as_str()))
            }
            Err(Denial::CallerBuckets) => ("caller_buckets", None),
            Err(Denial::Unavailable) => ("unavailable", None),
        };
        self.metrics.record_decision(outcome, field);
        match result {
            Ok(receipt) => {
                // A subscription is charged once, when it starts. Its events
                // are never refunded.
                let (kind, _) = payload.filtered_operation_for_plan.parts();
                if plan.is_refundable() && !matches!(kind, OperationKind::Subscription) {
                    let refunds = plan.pending_refunds();
                    payload
                        .context
                        .insert(ReservedCharges(Some((caller, receipt, refunds))));
                }
                OnGraphqlAnalysisHookResult::Proceed
            }
            Err(Denial::Exceeded(i)) => {
                let rule = plan.charges[i].rule;
                let mut error = GraphQLError::from_message_and_code(&rule.message, "RATE_LIMITED");
                if !rule.is_global() {
                    error
                        .extensions
                        .extensions
                        .insert("field".into(), json!(&rule.coordinate));
                }
                reject(error, StatusCode::TOO_MANY_REQUESTS)
            }
            Err(Denial::CallerBuckets) => reject(
                GraphQLError::from_message_and_code(
                    "Too many active rate limits for this caller",
                    "RATE_LIMITED",
                ),
                StatusCode::TOO_MANY_REQUESTS,
            ),
            Err(Denial::Unavailable) => {
                reject(unavailable_error(), StatusCode::SERVICE_UNAVAILABLE)
            }
        }
    }

    async fn on_execute<'exec>(
        &'exec self,
        payload: OnExecuteStartHookPayload<'exec>,
    ) -> OnExecuteStartHookResult<'exec> {
        let reserved = payload
            .context
            .get_mut::<ReservedCharges>()
            .and_then(|mut reserved| reserved.0.take());
        let Some((caller, receipt, pending)) = reserved else {
            return payload.proceed();
        };
        let store = self.store.clone();
        let metrics = self.metrics.clone();
        payload.on_end(move |end| {
            let refunds = pending.into_refunds(&end.errors);
            if receipt != Receipt::Uncharged {
                metrics
                    .refunds
                    .add(refunds.iter().map(|r| r.cost).sum(), &[]);
            }
            store.refund(caller, refunds, receipt);
            end.proceed()
        })
    }
}

impl RateLimitPlugin {
    /// Whether the caller matches one of the `bypass` entries.
    fn is_bypassed(&self, req: &OnGraphqlAnalysisHookPayload<'_>) -> bool {
        if !self.bypass_networks.is_empty()
            && let Some(ip) = req.context.get_ref::<ClientIp>()
            && self.bypass_networks.iter().any(|net| net.contains(&ip.0))
        {
            return true;
        }
        let JwtRequestDetails::Authenticated { claims, scopes, .. } =
            req.client_request_details.jwt.as_ref()
        else {
            return false;
        };
        let scoped = scopes
            .iter()
            .flatten()
            .any(|scope| self.bypass_scopes.contains(scope));
        scoped
            || self.bypass_claims.iter().any(|(path, expected)| {
                find_claim(claims, path).is_some_and(|value| claim_matches(value, expected))
            })
    }

    /// A hash that identifies the caller, from the trusted header, then the
    /// verified JWT, then the client IP address. Each source has its own
    /// label, so values from different sources never collide.
    fn caller_key(&self, req: &OnGraphqlAnalysisHookPayload<'_>) -> Key {
        let details = &req.client_request_details;
        let mut hash = Sha256::new();
        if let Some(header) = &self.identity_header
            && let Some(value) = details
                .headers
                .get(header.as_str())
                .filter(|v| !v.is_empty())
        {
            hash.update(b"header:");
            hash.update(value.as_bytes());
            return hash.finalize().into();
        }
        if let JwtRequestDetails::Authenticated { claims, .. } = details.jwt.as_ref() {
            let iss = find_claim(claims, "iss")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            // Prefix every value with its length, so that values can't run
            // into each other.
            let mut jwt = |values: &[&Claim]| {
                hash.update(b"jwt:");
                hash.update((iss.len() as u64).to_be_bytes());
                hash.update(iss);
                for value in values {
                    let value = hive_router::sonic_rs::to_string(value).unwrap_or_default();
                    hash.update((value.len() as u64).to_be_bytes());
                    hash.update(value);
                }
            };
            // Use the configured claims only when the token has all of them.
            // Otherwise the subject still tells callers apart.
            let values: Option<Vec<_>> = self
                .identity_claims
                .iter()
                .map(|c| find_claim(claims, c))
                .collect();
            if let Some(values) = values.filter(|v| !v.is_empty()) {
                jwt(&values);
                return hash.finalize().into();
            }
            if let Some(sub) = find_claim(claims, "sub").filter(|v| v.is_str()) {
                jwt(&[sub]);
                return hash.finalize().into();
            }
        }
        if let Some(ip) = req.context.get_ref::<ClientIp>() {
            hash.update(b"peer:");
            hash.update(client::address_key(ip.0, self.ipv6_prefix));
        } else {
            hash.update(b"anonymous");
        }
        hash.finalize().into()
    }
}

/// Finds a claim by its dotted path, such as `org.id`.
fn find_claim<'a>(claims: &'a Claim, path: &str) -> Option<&'a Claim> {
    path.split('.')
        .try_fold(claims, |value, part| value.get(part))
}

/// Whether a claim equals `expected` as a string, number or boolean. A list
/// claim matches if any of its items does.
fn claim_matches(value: &Claim, expected: &str) -> bool {
    if let Some(items) = value.as_array() {
        return items.iter().any(|item| claim_matches(item, expected));
    }
    match value.as_str() {
        Some(s) => s == expected,
        None => {
            (value.is_number() || value.is_boolean())
                && hive_router::sonic_rs::to_string(value).is_ok_and(|s| s == expected)
        }
    }
}

fn unavailable_error() -> GraphQLError {
    GraphQLError::from_message_and_code("Rate limiter unavailable", "RATE_LIMIT_UNAVAILABLE")
}

/// Ends the request with a single GraphQL error.
fn reject(error: GraphQLError, status: StatusCode) -> OnGraphqlAnalysisHookResult {
    OnGraphqlAnalysisHookResult::EndWithResponse(
        PlanExecutionOutput::from_graphql_error_to_response(error, status),
    )
}

/// Hooks for the benchmarks in `benches/`. Not part of the public API.
#[doc(hidden)]
pub mod bench {
    use std::time::Duration;

    use crate::{
        schema::{ChargeMode, Rule},
        store::{self, Charge},
    };

    /// The in-memory store with a single one-minute rule, timed without a
    /// Router.
    pub struct Memory {
        store: store::Memory,
        rule: Rule,
    }

    impl Memory {
        /// A store whose rule allows `max` units per bucket, with room for
        /// `buckets` buckets in total and per caller.
        pub fn new(max: u64, buckets: usize) -> Self {
            Self {
                store: store::Memory::new(buckets, buckets),
                rule: Rule {
                    coordinate: "Query.bench".into(),
                    max,
                    window: Duration::from_secs(60),
                    message: String::new(),
                    identities: vec![],
                    weight: None,
                    charge: ChargeMode::Always,
                },
            }
        }

        /// Charges one unit to a caller's bucket and returns whether it was
        /// admitted.
        pub fn check(&self, caller: u64, bucket: u64) -> bool {
            let mut caller_key = [0; 32];
            caller_key[..8].copy_from_slice(&caller.to_le_bytes());
            let mut key = caller_key;
            key[8..16].copy_from_slice(&bucket.to_le_bytes());
            let charge = Charge {
                key,
                rule: &self.rule,
                cost: 1,
            };
            self.store.check(caller_key, &[charge]).is_ok()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive_router::sonic_rs::json;

    #[test]
    fn claims_resolve_by_path_and_match_scalars_and_arrays() {
        let claims = json!({ "org": { "id": 7, "roles": ["admin", "ops"] }, "staff": true });
        let find = |path| find_claim(&claims, path);
        assert_eq!(find("org.id").and_then(|v| v.as_i64()), Some(7));
        assert!(find("org.missing").is_none());
        assert!(claim_matches(find("org.id").unwrap(), "7"));
        assert!(claim_matches(find("org.roles").unwrap(), "ops"));
        assert!(!claim_matches(find("org.roles").unwrap(), "guest"));
        assert!(claim_matches(find("staff").unwrap(), "true"));
        assert!(!claim_matches(find("org").unwrap(), "7"));
    }
}
