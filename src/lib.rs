//! Field-level sliding windows for Hive Router's configured supergraph.
//!
//! Use the bundled `hive-router-ratelimit` binary or register [`RateLimitPlugin`]
//! in a custom Router built against the same version of `hive-router`.
//!
//! ```
//! use hive_ratelimit_plugin::RateLimitPlugin;
//! use hive_router::PluginRegistry;
//!
//! let plugins = PluginRegistry::new().register::<RateLimitPlugin>();
//! ```
//!
//! Enable `plugins.rate_limit` in Router YAML and compose the `@rateLimit`
//! directive into the supergraph, or configure `rules` in YAML. A quota
//! violation rejects the entire operation before planning. Counters are
//! process-local unless the optional `redis` feature and a shared endpoint are
//! both configured.
//! Use `redis.mode: cluster` for Redis Cluster discovery or `redis.mode: proxy`
//! for a slot-enforcing endpoint that handles routing. Every mode keeps all
//! fields in a caller's operation in the same slot for atomic quota checks.
//! The `aws-iam`, `azure-entra` and `gcp-iam` features each include Redis
//! support. Enable `cloud-auth` for all three and set `redis.auth.provider`
//! to select one at runtime. Cloud credentials require a verified TLS URL.
//! The optional `graphiql` feature selects Router's GraphiQL explorer in
//! place of Hive Laboratory, removing the build-time npm requirement.
//!
//! Decisions, bucket usage and Redis health are recorded as OpenTelemetry
//! metrics through Router's configured `telemetry.metrics` exporters.
//!
//! See the [setup guide](https://github.com/davidweterings/hive-ratelimit-plugin#readme)
//! for Federation SDL, caller identity and storage settings.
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

use metrics::{Metrics, Outcome};
use schema::{Policy, RuleConfig, Settings};
use store::{Denial, Key, Memory, Receipt, Store};

/// Deserialized from `plugins.rate_limit.config` by Hive Router.
///
/// By default, memory holds 100,000 live buckets and the caller is identified
/// by verified JWT issuer and subject, falling back to the HTTP peer IP.
/// IPv6 peers share a bucket per /64. Set `trusted_proxies` to read the client
/// address from `X-Forwarded-For` behind those proxies, and `identity_claims`
/// to identify JWT callers by other claims, such as a tenant.
/// Set `require_rules: true` to reject schemas with no rules.
/// Only configure `identity_header` for a header set by trusted infrastructure;
/// callers without it fall back to their JWT, then their address.
/// An operation may address at most 100 distinct buckets and a caller may hold
/// at most 1,000 live buckets, which bounds the storage one caller can take.
/// `rules` set field limits in YAML, overriding directives, and `global`
/// limits every operation of a caller. `bypass` exempts trusted callers.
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

/// Callers exempt from every limit: from a trusted network, or with a
/// verified JWT that has one of the scopes or matches one of the claims.
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct Bypass {
    networks: Vec<String>,
    scopes: Vec<String>,
    claims: HashMap<String, String>,
}

/// The client address after trusted proxies, set for every HTTP request.
struct Peer(IpAddr);

/// Charges of `errors` rules, refunded after execution unless they fail.
struct PendingRefund(Option<(Key, Receipt, operation::Pending)>);

struct Generation {
    schema: Weak<ConsumerSchema>,
    policy: Arc<Policy>,
}

/// Registers the `rate_limit` plugin for [`hive_router::PluginRegistry`].
///
/// The plugin compiles the directives on each schema load. It charges the
/// normalized operation atomically, sharing counters across Router workers.
pub struct RateLimitPlugin {
    header: Option<HeaderName>,
    claims: Vec<String>,
    trusted_proxies: Vec<IpNet>,
    ipv6_prefix: u8,
    max_operation_buckets: usize,
    require_rules: bool,
    settings: Settings,
    bypass_networks: Vec<IpNet>,
    bypass_scopes: Vec<String>,
    bypass_claims: HashMap<String, String>,
    generations: RwLock<Vec<Generation>>,
    dedupe_enabled: bool,
    next_request: AtomicU64,
    store: Arc<Store>,
    metrics: Arc<Metrics>,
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
        let header = config.identity_header.map(|h| h.parse()).transpose()?;
        let networks = |list: &[String]| {
            list.iter()
                .map(|net| client::network(net))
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
        let metrics = Arc::new(Metrics::global());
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
        let meter = hive_router::opentelemetry::global::meter_with_scope(metrics::scope());
        let gauges = Metrics::observe(&meter, Arc::downgrade(&store));
        payload.initialize_plugin(Self {
            dedupe_enabled,
            header,
            claims: config.identity_claims,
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
            next_request: AtomicU64::new(0),
        })
    }

    fn on_supergraph_reload<'exec>(
        &'exec self,
        payload: OnSupergraphLoadStartHookPayload,
    ) -> OnSupergraphLoadStartHookResult<'exec> {
        payload.on_end(move |end| {
            let graph = &end.new_supergraph;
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
                payload.context.insert(Peer(ip));
            }
            payload.proceed()
        })
    }

    async fn on_graphql_validation<'exec>(
        &'exec self,
        payload: OnGraphQLValidationStartHookPayload<'exec>,
    ) -> OnGraphQLValidationStartHookResult<'exec> {
        // Match by schema instance, not SDL hash. A reload can change only
        // directives, and old requests may still be in flight.
        let schema = Arc::downgrade(&payload.schema);
        let policy = self
            .generations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|g| g.schema.ptr_eq(&schema))
            .map(|g| g.policy.clone());
        let Some(policy) = policy else {
            return payload.end_with_graphql_error(unavailable(), StatusCode::SERVICE_UNAVAILABLE);
        };
        if self.dedupe_enabled && policy.limited() && policy.may_limit(&payload.document) {
            // Inbound deduplication happens before analysis. Each request
            // needs its own decision, even for simultaneous identical queries.
            payload.add_inbound_dedupe_partition(self.next_request.fetch_add(1, Ordering::Relaxed));
        }
        payload.context.insert(policy);
        payload.proceed()
    }

    async fn on_graphql_analysis<'exec>(
        &'exec self,
        payload: &mut OnGraphqlAnalysisHookPayload<'exec>,
    ) -> OnGraphqlAnalysisHookResult {
        let Some(policy) = payload.context.get_ref::<Arc<Policy>>().map(|p| p.clone()) else {
            return reject(unavailable(), StatusCode::SERVICE_UNAVAILABLE);
        };
        if !policy.limited() {
            return OnGraphqlAnalysisHookResult::Proceed;
        }
        if self.bypassed(payload) {
            self.metrics.decision(Outcome::Bypassed, None);
            return OnGraphqlAnalysisHookResult::Proceed;
        }
        let caller = self.caller(payload);
        let plan = match operation::plan(&policy, payload, caller, self.max_operation_buckets) {
            Ok(plan) => plan,
            Err(operation::Error::TooManyBuckets) => {
                self.metrics.decision(Outcome::TooManyBuckets, None);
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
                self.metrics.decision(Outcome::Unavailable, None);
                return reject(unavailable(), StatusCode::SERVICE_UNAVAILABLE);
            }
        };
        if plan.charges.is_empty() {
            // No limited field was selected.
            return OnGraphqlAnalysisHookResult::Proceed;
        }
        let result = self.store.check(caller, &plan.charges).await;
        let (outcome, field) = match &result {
            Ok(_) => (Outcome::Admitted, None),
            Err(Denial::Exceeded(i)) => (
                Outcome::Limited,
                Some(plan.charges[*i].rule.coordinate.as_str()),
            ),
            Err(Denial::CallerBuckets) => (Outcome::CallerBuckets, None),
            Err(Denial::Unavailable) => (Outcome::Unavailable, None),
        };
        self.metrics.decision(outcome, field);
        match result {
            Ok(receipt) => {
                // A subscription is charged once, at setup, whatever its events.
                let (kind, _) = payload.filtered_operation_for_plan.parts();
                if plan.refundable() && !matches!(kind, OperationKind::Subscription) {
                    payload
                        .context
                        .insert(PendingRefund(Some((caller, receipt, plan.pending()))));
                }
                OnGraphqlAnalysisHookResult::Proceed
            }
            Err(Denial::Exceeded(i)) => {
                let rule = plan.charges[i].rule;
                let mut error = GraphQLError::from_message_and_code(&rule.message, "RATE_LIMITED");
                if !rule.global() {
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
            Err(Denial::Unavailable) => reject(unavailable(), StatusCode::SERVICE_UNAVAILABLE),
        }
    }

    async fn on_execute<'exec>(
        &'exec self,
        payload: OnExecuteStartHookPayload<'exec>,
    ) -> OnExecuteStartHookResult<'exec> {
        let pending = payload
            .context
            .get_mut::<PendingRefund>()
            .and_then(|mut pending| pending.0.take());
        let Some((caller, receipt, pending)) = pending else {
            return payload.proceed();
        };
        let store = self.store.clone();
        let metrics = self.metrics.clone();
        payload.on_end(move |end| {
            let refunds = pending.refunds(&end.errors);
            if receipt != Receipt::Uncharged {
                metrics.refunded(refunds.iter().map(|r| r.cost).sum());
            }
            store.refund(caller, refunds, receipt);
            end.proceed()
        })
    }
}

impl RateLimitPlugin {
    fn bypassed(&self, req: &OnGraphqlAnalysisHookPayload<'_>) -> bool {
        if !self.bypass_networks.is_empty()
            && let Some(peer) = req.context.get_ref::<Peer>()
            && self.bypass_networks.iter().any(|net| net.contains(&peer.0))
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
                claim(claims, path).is_some_and(|value| claim_matches(value, expected))
            })
    }

    // A trusted header comes first, then the verified JWT, then the address.
    fn caller(&self, req: &OnGraphqlAnalysisHookPayload<'_>) -> Key {
        let details = &req.client_request_details;
        let mut hash = Sha256::new();
        if let Some(header) = &self.header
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
            let iss = claim(claims, "iss")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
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
            // Configured claims identify the caller only when all are present;
            // otherwise the subject still separates callers.
            let values: Option<Vec<_>> = self.claims.iter().map(|c| claim(claims, c)).collect();
            if let Some(values) = values.filter(|v| !v.is_empty()) {
                jwt(&values);
                return hash.finalize().into();
            }
            if let Some(sub) = claim(claims, "sub").filter(|v| v.is_str()) {
                jwt(&[sub]);
                return hash.finalize().into();
            }
        }
        if let Some(peer) = req.context.get_ref::<Peer>() {
            hash.update(b"peer:");
            hash.update(client::bucket(peer.0, self.ipv6_prefix));
        } else {
            hash.update(b"anonymous");
        }
        hash.finalize().into()
    }
}

/// A claim by dotted path, such as `org.id`.
fn claim<'a>(claims: &'a Claim, path: &str) -> Option<&'a Claim> {
    path.split('.')
        .try_fold(claims, |value, part| value.get(part))
}

// Equal as a string, number or boolean, or contained in an array claim.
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

fn unavailable() -> GraphQLError {
    GraphQLError::from_message_and_code("Rate limiter unavailable", "RATE_LIMIT_UNAVAILABLE")
}

fn reject(error: GraphQLError, status: StatusCode) -> OnGraphqlAnalysisHookResult {
    OnGraphqlAnalysisHookResult::EndWithResponse(
        PlanExecutionOutput::from_graphql_error_to_response(error, status),
    )
}

/// Not public API: lets `benches/` time the storage hot path without a Router.
#[doc(hidden)]
pub mod bench {
    use std::time::Duration;

    use crate::{
        schema::{ChargeMode, Rule},
        store::{self, Charge},
    };

    pub struct Memory {
        store: store::Memory,
        rule: Rule,
    }

    impl Memory {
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

        /// Charge one unit to a caller's bucket.
        pub fn check(&self, caller: u64, bucket: u64) -> bool {
            let mut who = [0; 32];
            who[..8].copy_from_slice(&caller.to_le_bytes());
            let mut key = who;
            key[8..16].copy_from_slice(&bucket.to_le_bytes());
            let charge = Charge {
                key,
                rule: &self.rule,
                cost: 1,
            };
            self.store.check(who, &[charge]).is_ok()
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
        assert_eq!(claim(&claims, "org.id").and_then(|v| v.as_i64()), Some(7));
        assert!(claim(&claims, "org.missing").is_none());
        assert!(claim_matches(claim(&claims, "org.id").unwrap(), "7"));
        assert!(claim_matches(claim(&claims, "org.roles").unwrap(), "ops"));
        assert!(!claim_matches(
            claim(&claims, "org.roles").unwrap(),
            "guest"
        ));
        assert!(claim_matches(claim(&claims, "staff").unwrap(), "true"));
        assert!(!claim_matches(claim(&claims, "org").unwrap(), "7"));
    }
}
