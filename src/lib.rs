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
//! directive into the supergraph. A quota violation rejects the entire operation
//! before planning. Counters are process-local unless the optional `redis`
//! feature and a shared endpoint are both configured.
//! Use `redis.mode: cluster` for Redis Cluster discovery or `redis.mode: proxy`
//! for a slot-enforcing endpoint that handles routing. Both keep all fields
//! in a caller's operation in the same slot for atomic quota checks.
//! The `aws-iam`, `azure-entra` and `gcp-iam` features each include Redis
//! support. Enable `cloud-auth` for all three and set `redis.auth.provider`
//! to select one at runtime. Cloud credentials require a verified TLS URL.
//! The optional `graphiql` feature selects Router's GraphiQL explorer in
//! place of Hive Laboratory, removing the build-time npm requirement.
//!
//! See the [setup guide](https://github.com/davidweterings/hive-ratelimit-plugin#readme)
//! for Federation SDL, caller identity and storage settings.
#![forbid(unsafe_code)]
mod operation;
mod schema;
#[cfg(feature = "redis")]
mod shared;
mod store;

use std::sync::{
    Arc, RwLock, Weak,
    atomic::{AtomicU64, Ordering},
};

use hive_router::{
    GraphQLError, PlanExecutionOutput, async_trait,
    executor::execution::client_request_details::JwtRequestDetails,
    http::{HeaderName, StatusCode},
    plugins::{
        hooks::{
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
    query_planner::consumer_schema::ConsumerSchema,
    sonic_rs::{JsonValueTrait, json},
};
use serde::Deserialize;
use sha2::{Digest, Sha256};

use schema::Policy;
use store::{Denial, Key, Memory, Store};

/// Deserialized from `plugins.rate_limit.config` by Hive Router.
///
/// By default, memory holds 100,000 live events and the caller is identified
/// by verified JWT issuer and subject, falling back to the HTTP peer IP.
/// Set `require_rules: true` to reject schemas with no directive applications.
/// Only configure `identity_header` for a header set by trusted infrastructure.
#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    identity_header: Option<String>,
    require_rules: bool,
    max_events: Option<usize>,
    #[cfg(feature = "redis")]
    redis: Option<shared::RedisConfig>,
}

struct Peer(std::net::IpAddr);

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
    require_rules: bool,
    generations: RwLock<Vec<Generation>>,
    dedupe_enabled: bool,
    next_request: AtomicU64,
    store: Store,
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
        let max_events = config.max_events.unwrap_or(100_000);
        if max_events == 0 {
            return Err("max_events must be positive".into());
        }
        let store = Store::Memory(Memory::new(max_events).into());
        #[cfg(feature = "redis")]
        let store = if let Some(redis) = config.redis {
            if config.max_events.is_some() {
                return Err("max_events only applies to memory storage".into());
            }
            Store::Redis(Box::new(shared::Redis::new(redis)?))
        } else {
            store
        };

        let dedupe_enabled = payload
            .router_config()
            .traffic_shaping
            .router
            .dedupe
            .enabled;
        payload.initialize_plugin(Self {
            dedupe_enabled,
            header,
            require_rules: config.require_rules,
            store,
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
            let policy = match Policy::compile(&graph.supergraph_schema) {
                Ok(p) if self.require_rules && p.rule_count == 0 => {
                    return end.end_with_response(Err(GraphQLError::from(
                        "Expected @rateLimit directives in the composed supergraph",
                    )));
                }
                Ok(p) => p,
                Err(message) => return end.end_with_response(Err(GraphQLError::from(message))),
            };
            hive_router::tracing::info!(
                rules = policy.rule_count,
                "Compiled @rateLimit directives"
            );
            let mut active = self.generations.write().unwrap();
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
            if let Some(addr) = payload.router_http_request.peer_addr() {
                payload.context.insert(Peer(addr.ip()));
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
            .unwrap()
            .iter()
            .find(|g| g.schema.ptr_eq(&schema))
            .map(|g| g.policy.clone());
        let Some(policy) = policy else {
            return payload.end_with_graphql_error(unavailable(), StatusCode::SERVICE_UNAVAILABLE);
        };
        if self.dedupe_enabled && policy.rule_count > 0 && policy.may_limit(&payload.document) {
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
        if policy.rule_count == 0 {
            return OnGraphqlAnalysisHookResult::Proceed;
        }
        let caller = self.caller(payload);
        let charges = match operation::charges(&policy, payload, caller) {
            Ok(charges) => charges,
            Err(reason) => {
                hive_router::tracing::error!(reason, "Rate limit analysis failed");
                return reject(unavailable(), StatusCode::SERVICE_UNAVAILABLE);
            }
        };
        match self.store.check(caller, &charges).await {
            Ok(()) => OnGraphqlAnalysisHookResult::Proceed,
            Err(Denial::Exceeded(i)) => {
                let rule = charges[i].rule;
                let mut error = GraphQLError::from_message_and_code(&rule.message, "RATE_LIMITED");
                error
                    .extensions
                    .extensions
                    .insert("field".into(), json!(&rule.coordinate));
                reject(error, StatusCode::TOO_MANY_REQUESTS)
            }
            Err(Denial::Unavailable) => reject(unavailable(), StatusCode::SERVICE_UNAVAILABLE),
        }
    }
}

impl RateLimitPlugin {
    fn caller(&self, req: &OnGraphqlAnalysisHookPayload<'_>) -> Key {
        let details = &req.client_request_details;
        let mut hash = Sha256::new();
        if let Some(header) = &self.header {
            if let Some(value) = details
                .headers
                .get(header.as_str())
                .filter(|v| !v.is_empty())
            {
                hash.update(b"header:");
                hash.update(value.as_bytes());
                return hash.finalize().into();
            }
        } else if let JwtRequestDetails::Authenticated { claims, .. } = details.jwt.as_ref()
            && let Some(sub) = claims.get("sub").and_then(|v| v.as_str())
        {
            let iss = claims
                .get("iss")
                .and_then(|v| v.as_str())
                .unwrap_or_default();
            hash.update(b"jwt:");
            hash.update((iss.len() as u64).to_be_bytes());
            hash.update(iss);
            hash.update(sub);
            return hash.finalize().into();
        }
        if let Some(peer) = req.context.get_ref::<Peer>() {
            hash.update(b"peer:");
            hash.update(peer.0.to_string());
        } else {
            hash.update(b"anonymous");
        }
        hash.finalize().into()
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
