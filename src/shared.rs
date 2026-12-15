use std::{
    collections::HashMap,
    path::PathBuf,
    sync::{Arc, Mutex, PoisonError},
    time::{Duration, Instant},
};

use redis::{
    Client, ErrorKind, FromRedisValue, RedisResult, Script, ServerErrorKind, TlsCertificates,
    aio::{ConnectionLike, ConnectionManager, ConnectionManagerConfig},
    cluster::ClusterClient,
    cluster_async::ClusterConnection,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::{sync::OnceCell, time::timeout};

use crate::{
    metrics::Metrics,
    schema::ChargeMode,
    store::{Charge, Denial, Key, Refund},
};

#[cfg(any(feature = "aws-iam", feature = "azure-entra", feature = "gcp-iam"))]
mod auth;

const WINDOW: &str = include_str!("window.lua");
const REFUND: &str = include_str!("refund.lua");

// Buckets known to be full, per shard. Bounded so a flood of distinct
// buckets can't grow it.
const DENIED_PER_SHARD: usize = 1024;
const DENIED_SHARDS: usize = 64;

/// Until when each bucket stays full, and at which limit.
type FullBuckets = HashMap<Key, (Instant, u64)>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisConfig {
    url_env: String,
    prefix: String,
    timeout_ms: Option<u64>,
    #[serde(default)]
    mode: Mode,
    ca_cert_path: Option<PathBuf>,
    #[cfg(any(feature = "aws-iam", feature = "azure-entra", feature = "gcp-iam"))]
    auth: Option<auth::Config>,
    #[serde(default)]
    pub on_error: OnError,
}

/// What protected operations do while Redis is unreachable or times out.
#[derive(Clone, Copy, Default, Deserialize, PartialEq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum OnError {
    /// Reject them with HTTP 503.
    #[default]
    Deny,
    /// Admit them without limits.
    Allow,
    /// Limit them in this Router's memory until Redis recovers.
    Local,
}

#[derive(Clone, Copy, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Mode {
    #[default]
    Standalone,
    Cluster,
    Proxy,
}

enum Endpoint {
    Direct {
        client: Box<Client>,
        settings: ConnectionManagerConfig,
        connection: OnceCell<ConnectionManager>,
    },
    Cluster {
        client: Box<ClusterClient>,
        connection: OnceCell<ClusterConnection>,
    },
}

pub struct Redis {
    endpoint: Endpoint,
    script: Script,
    refund: Script,
    prefix: String,
    timeout: Duration,
    max_caller_buckets: u64,
    // Local until-instants for full buckets, with the limit they were full
    // at. Saves a round trip per request from callers already over a limit.
    denied: Box<[Mutex<FullBuckets>]>,
    pub metrics: Arc<Metrics>,
}

impl Redis {
    pub fn new(
        config: RedisConfig,
        max_caller_buckets: usize,
        metrics: Arc<Metrics>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let url =
            std::env::var(&config.url_env).map_err(|_| "Missing Redis URL environment variable")?;
        let mut redis = Self::from_url(config, &url)?;
        redis.max_caller_buckets = max_caller_buckets as u64;
        redis.metrics = metrics;
        Ok(redis)
    }

    fn from_url(config: RedisConfig, url: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let timeout = Duration::from_millis(config.timeout_ms.unwrap_or(500));
        if config.prefix.trim().is_empty() || timeout.is_zero() {
            return Err("Redis prefix must be nonempty and timeout_ms must be positive".into());
        }
        if config.prefix.contains(['{', '}']) {
            return Err("Redis prefixes must not contain hash tags".into());
        }
        #[cfg(any(feature = "aws-iam", feature = "azure-entra", feature = "gcp-iam"))]
        let provider = config
            .auth
            .map(|auth| auth.provider(url, timeout))
            .transpose()?;
        let certs = if let Some(path) = config.ca_cert_path {
            if !url.starts_with("rediss://") {
                return Err("Redis ca_cert_path requires a rediss:// URL".into());
            }
            Some(TlsCertificates {
                client_tls: None,
                root_cert: Some(std::fs::read(path).map_err(|_| "Cannot read Redis CA file")?),
            })
        } else {
            None
        };
        let endpoint = match config.mode {
            Mode::Cluster => {
                let mut builder = ClusterClient::builder([url])
                    .connection_timeout(timeout)
                    .response_timeout(timeout);
                if let Some(certs) = certs {
                    builder = builder.certs(certs);
                }
                #[cfg(any(feature = "aws-iam", feature = "azure-entra", feature = "gcp-iam"))]
                if let Some(provider) = provider {
                    builder = builder.set_credentials_provider(provider);
                }
                let client = builder
                    .build()
                    .map_err(|_| "Invalid Redis cluster URL or CA")?;
                Endpoint::Cluster {
                    client: Box::new(client),
                    connection: OnceCell::new(),
                }
            }
            Mode::Standalone | Mode::Proxy => {
                let client = match certs {
                    Some(certs) => Client::build_with_tls(url, certs),
                    None => Client::open(url),
                }
                .map_err(|_| "Invalid Redis URL or CA")?;
                let settings = ConnectionManagerConfig::new()
                    .set_connection_timeout(Some(timeout))
                    .set_response_timeout(Some(timeout));
                #[cfg(any(feature = "aws-iam", feature = "azure-entra", feature = "gcp-iam"))]
                let settings = match provider {
                    Some(provider) => settings.set_credentials_provider(provider),
                    None => settings,
                };
                Endpoint::Direct {
                    client: Box::new(client),
                    settings,
                    connection: OnceCell::new(),
                }
            }
        };
        Ok(Self {
            endpoint,
            script: Script::new(WINDOW),
            refund: Script::new(REFUND),
            prefix: config.prefix,
            timeout,
            max_caller_buckets: 1_000,
            denied: (0..DENIED_SHARDS).map(|_| Mutex::default()).collect(),
            metrics: Arc::new(Metrics::disabled()),
        })
    }

    pub async fn check(&self, caller: Key, charges: &[Charge<'_>]) -> Result<u64, Denial> {
        if let Some(i) = self.known_full(caller, charges) {
            self.metrics.redis.cached_denial();
            return Err(Denial::Exceeded(i));
        }
        let (keys, mut args) = self.keys(caller, charges.iter().map(|c| c.key));
        args.push(self.max_caller_buckets);
        for c in charges {
            args.extend([c.cost, c.rule.max, c.rule.window.as_millis() as u64]);
        }
        let sent = Instant::now();
        let result = timeout(
            self.timeout,
            self.run::<Vec<i64>>(WINDOW, &self.script, &keys, &args),
        )
        .await;
        self.record("check", &result, sent);
        let reply = match result {
            Ok(Ok(reply)) => reply,
            Ok(Err(err)) => {
                hive_router::tracing::debug!(kind = ?err.kind(), "Redis rate limit check failed");
                return Err(Denial::Unavailable);
            }
            Err(_) => return Err(Denial::Unavailable),
        };
        let &[status, now, free] = reply.as_slice() else {
            return Err(Denial::Unavailable);
        };
        match status {
            0 => Ok(now as u64),
            -1 => Err(Denial::CallerBuckets),
            i if i > 0 && i as usize <= charges.len() => {
                let c = &charges[i as usize - 1];
                // Refunds can free quota early, so only remember buckets of
                // rules that always charge.
                if free > now && c.rule.charge == ChargeMode::Always {
                    let until = sent + Duration::from_millis((free - now) as u64);
                    self.remember_full(caller, c.key, c.rule.max, until);
                }
                Err(Denial::Exceeded(i as usize - 1))
            }
            _ => Err(Denial::Unavailable),
        }
    }

    /// Give back charges made at server time `at`. Failures are only logged:
    /// the charge then stays, which errs on the side of limiting.
    pub async fn refund(&self, caller: Key, refunds: &[Refund], at: u64) {
        let (keys, mut args) = self.keys(caller, refunds.iter().map(|r| r.key));
        args.push(at);
        for r in refunds {
            args.extend([r.cost, r.window.as_millis() as u64]);
        }
        let sent = Instant::now();
        let result = timeout(
            self.timeout,
            self.run::<i64>(REFUND, &self.refund, &keys, &args),
        )
        .await;
        self.record("refund", &result, sent);
        if !matches!(result, Ok(Ok(_))) {
            hive_router::tracing::debug!("Redis rate limit refund failed");
        }
    }

    fn record<T, E>(
        &self,
        script: &'static str,
        result: &Result<RedisResult<T>, E>,
        sent: Instant,
    ) {
        let outcome = match result {
            Ok(Ok(_)) => "ok",
            Ok(Err(_)) => "error",
            Err(_) => "timeout",
        };
        self.metrics
            .redis
            .call(script, outcome, sent.elapsed().as_secs_f64());
    }

    fn denied(&self, caller: Key) -> std::sync::MutexGuard<'_, FullBuckets> {
        self.denied[caller[0] as usize % DENIED_SHARDS]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn known_full(&self, caller: Key, charges: &[Charge<'_>]) -> Option<usize> {
        let now = Instant::now();
        let denied = self.denied(caller);
        if denied.is_empty() {
            return None;
        }
        charges.iter().position(|c| {
            denied
                .get(&c.key)
                .is_some_and(|&(until, max)| until > now && max == c.rule.max)
        })
    }

    fn remember_full(&self, caller: Key, key: Key, max: u64, until: Instant) {
        let mut denied = self.denied(caller);
        if denied.len() >= DENIED_PER_SHARD {
            let now = Instant::now();
            denied.retain(|_, (until, _)| *until > now);
        }
        if denied.len() < DENIED_PER_SHARD {
            denied.insert(key, (until, max));
        }
    }

    // Every key of a caller shares one hash tag, so an operation's buckets
    // stay in one slot for an atomic check without pinning all callers to
    // one slot. Scope the caller digest to the prefix instead of exposing a
    // stable identifier across tenants.
    fn key_prefix(&self, caller: Key) -> String {
        let digest = Sha256::new()
            .chain_update(&self.prefix)
            .chain_update(caller)
            .finalize();
        format!("{}:{{{digest:x}}}", self.prefix)
    }

    /// The caller's live bucket index, then two keys per bucket.
    fn keys(
        &self,
        caller: Key,
        buckets: impl ExactSizeIterator<Item = Key>,
    ) -> (Vec<String>, Vec<u64>) {
        let prefix = self.key_prefix(caller);
        let mut keys = Vec::with_capacity(buckets.len() * 2 + 1);
        keys.push(format!("{prefix}:caller"));
        for key in buckets {
            let hash = hex(&key);
            keys.push(format!("{prefix}:{hash}:events"));
            keys.push(format!("{prefix}:{hash}:counts"));
        }
        let args = Vec::with_capacity(keys.len() * 3 / 2 + 1);
        (keys, args)
    }

    async fn run<T: FromRedisValue>(
        &self,
        source: &str,
        script: &Script,
        keys: &[String],
        args: &[u64],
    ) -> RedisResult<T> {
        match &self.endpoint {
            Endpoint::Direct {
                client,
                settings,
                connection,
            } => {
                let mut conn = connection
                    .get_or_try_init(|| client.get_connection_manager_with_config(settings.clone()))
                    .await?
                    .clone();
                invoke(&mut conn, source, script, keys, args).await
            }
            Endpoint::Cluster { client, connection } => {
                let mut conn = connection
                    .get_or_try_init(|| client.get_async_connection())
                    .await?
                    .clone();
                invoke(&mut conn, source, script, keys, args).await
            }
        }
    }
}

// SCRIPT LOAD has no key to route by and can fan out to the whole cluster.
// EVAL after NOSCRIPT executes and caches on the owning node only.
async fn invoke<T: FromRedisValue>(
    conn: &mut impl ConnectionLike,
    source: &str,
    script: &Script,
    keys: &[String],
    args: &[u64],
) -> RedisResult<T> {
    let run = |cmd, script: &str| {
        let mut command = redis::cmd(cmd);
        command.arg(script).arg(keys.len()).arg(keys).arg(args);
        command
    };
    match run("EVALSHA", script.get_hash()).query_async(conn).await {
        Err(e) if e.kind() == ErrorKind::Server(ServerErrorKind::NoScript) => {
            run("EVAL", source).query_async(conn).await
        }
        result => result,
    }
}

fn hex(key: &Key) -> String {
    key.iter().fold(String::with_capacity(64), |mut s, b| {
        use std::fmt::Write;
        write!(s, "{b:02x}").unwrap();
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::Rule;

    fn config(mode: Mode, prefix: &str) -> RedisConfig {
        RedisConfig {
            mode,
            prefix: prefix.to_owned(),
            timeout_ms: None,
            url_env: "TEST_REDIS_URL".to_owned(),
            ca_cert_path: None,
            #[cfg(any(feature = "aws-iam", feature = "azure-entra", feature = "gcp-iam"))]
            auth: None,
            on_error: OnError::Deny,
        }
    }

    #[test]
    fn every_mode_shares_one_tag_per_caller_and_namespace() {
        let url = "rediss://localhost";
        let standalone = Redis::from_url(config(Mode::Standalone, "graph"), url).unwrap();
        let cluster = Redis::from_url(config(Mode::Cluster, "graph"), url).unwrap();
        let proxy = Redis::from_url(config(Mode::Proxy, "graph"), url).unwrap();
        let other = Redis::from_url(config(Mode::Cluster, "other"), url).unwrap();
        let tag = cluster.key_prefix([1; 32]);
        assert!(tag.starts_with("graph:{") && tag.ends_with('}'));
        assert_eq!(tag, proxy.key_prefix([1; 32]));
        assert_eq!(tag, standalone.key_prefix([1; 32]));
        assert_ne!(tag, cluster.key_prefix([2; 32]));
        assert_ne!(
            tag.split_once(':').unwrap().1,
            other.key_prefix([1; 32]).split_once(':').unwrap().1
        );
    }

    #[test]
    fn reject_fixed_hash_tags_and_plaintext_with_a_ca_file() {
        for mode in [Mode::Standalone, Mode::Cluster, Mode::Proxy] {
            assert!(Redis::from_url(config(mode, "{fixed}"), "redis://localhost").is_err());
        }
        let mut cfg = config(Mode::Cluster, "graph");
        cfg.ca_cert_path = Some("ca.pem".into());
        let error = Redis::from_url(cfg, "redis://localhost").err().unwrap();
        assert!(error.to_string().contains("rediss://"));
    }

    fn rule(max: u64, window: Duration, charge: ChargeMode) -> Rule {
        Rule {
            coordinate: "Query.test".into(),
            max,
            window,
            message: String::new(),
            identities: vec![],
            weight: None,
            charge,
        }
    }

    // Runs against TEST_REDIS_URL when `./scripts/test redis` provides one.
    async fn connect() -> Option<(Redis, redis::aio::MultiplexedConnection)> {
        let url = std::env::var("TEST_REDIS_URL").ok()?;
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        // Parallel tests can read the same clock value; keep their keys apart.
        static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let prefix = format!("unit-{nanos}-{n}");
        let store = Redis::from_url(config(Mode::Standalone, &prefix), &url).unwrap();
        let conn = Client::open(url.as_str())
            .unwrap()
            .get_multiplexed_async_connection()
            .await
            .unwrap();
        Some((store, conn))
    }

    #[tokio::test]
    async fn script_survives_partial_eviction_and_caps_caller_buckets() {
        let Some((mut store, mut conn)) = connect().await else {
            return;
        };
        store.max_caller_buckets = 2;
        let rule = rule(2, Duration::from_secs(60), ChargeMode::Errors);
        let charge = |id| Charge {
            key: [id; 32],
            rule: &rule,
            cost: 1,
        };
        let (caller, other) = ([0; 32], [9; 32]);
        let prefix = store.key_prefix(caller);
        let evict = |id: u8, suffix: &str| format!("{prefix}:{}:{suffix}", hex(&[id; 32]));

        store.check(caller, &[charge(1)]).await.unwrap();
        // Losing the weights used to fail every check until the window ended.
        let _: () = redis::cmd("DEL")
            .arg(evict(1, "counts"))
            .query_async(&mut conn)
            .await
            .unwrap();
        store.check(caller, &[charge(1)]).await.unwrap();
        store.check(caller, &[charge(1)]).await.unwrap();
        assert_eq!(
            store.check(caller, &[charge(1)]).await,
            Err(Denial::Exceeded(0))
        );
        // Losing the expiry index used to leave a total that never expired.
        let _: () = redis::cmd("DEL")
            .arg(evict(1, "events"))
            .query_async(&mut conn)
            .await
            .unwrap();
        store.check(caller, &[charge(1)]).await.unwrap();

        store.check(caller, &[charge(2)]).await.unwrap();
        assert_eq!(
            store.check(caller, &[charge(3)]).await,
            Err(Denial::CallerBuckets)
        );
        // Charging live buckets is still allowed, and other callers are unaffected.
        store.check(caller, &[charge(2)]).await.unwrap();
        store.check(other, &[charge(3)]).await.unwrap();
    }

    #[tokio::test]
    async fn refunds_return_quota_and_release_buckets() {
        let Some((mut store, _)) = connect().await else {
            return;
        };
        store.max_caller_buckets = 1;
        let window = Duration::from_secs(60);
        let rule = rule(2, window, ChargeMode::Errors);
        let charge = |id, cost| Charge {
            key: [id; 32],
            rule: &rule,
            cost,
        };
        let refund = |id, cost| Refund {
            key: [id; 32],
            cost,
            window,
        };
        let caller = [0; 32];
        let at = store.check(caller, &[charge(1, 2)]).await.unwrap();
        assert_eq!(
            store.check(caller, &[charge(2, 1)]).await,
            Err(Denial::CallerBuckets)
        );
        store.refund(caller, &[refund(1, 1)], at).await;
        let later = store.check(caller, &[charge(1, 1)]).await.unwrap();
        assert_eq!(
            store.check(caller, &[charge(1, 1)]).await,
            Err(Denial::Exceeded(0))
        );
        // Refunding everything, even more than was charged, releases the
        // bucket for the caller bound.
        store.refund(caller, &[refund(1, 5)], at).await;
        store.refund(caller, &[refund(1, 5)], later).await;
        store.check(caller, &[charge(2, 1)]).await.unwrap();
    }

    #[tokio::test]
    async fn full_buckets_are_denied_locally_until_their_oldest_slot_expires() {
        let Some((store, mut conn)) = connect().await else {
            return;
        };
        let window = Duration::from_millis(640);
        let always = rule(1, window, ChargeMode::Always);
        let caller = [0; 32];
        let charge = |rule| Charge {
            key: [1; 32],
            rule,
            cost: 1,
        };
        store.check(caller, &[charge(&always)]).await.unwrap();
        assert_eq!(
            store.check(caller, &[charge(&always)]).await,
            Err(Denial::Exceeded(0))
        );
        assert!(store.known_full(caller, &[charge(&always)]).is_some());
        // Remove the bucket behind the cache's back: the cache still denies.
        let prefix = store.key_prefix(caller);
        let _: () = redis::cmd("DEL")
            .arg(format!("{prefix}:{}:events", hex(&[1; 32])))
            .arg(format!("{prefix}:{}:counts", hex(&[1; 32])))
            .query_async(&mut conn)
            .await
            .unwrap();
        assert_eq!(
            store.check(caller, &[charge(&always)]).await,
            Err(Denial::Exceeded(0))
        );
        // A reload that changes the limit ignores the cached entry.
        let raised = rule(2, window, ChargeMode::Always);
        assert!(store.known_full(caller, &[charge(&raised)]).is_none());
        // The slot expires within one window plus one slot.
        tokio::time::sleep(window + window / 64 + Duration::from_millis(20)).await;
        store.check(caller, &[charge(&always)]).await.unwrap();
    }

    #[tokio::test]
    async fn busy_buckets_keep_a_bounded_number_of_slots() {
        let Some((store, mut conn)) = connect().await else {
            return;
        };
        let rule = rule(1_000_000, Duration::from_millis(640), ChargeMode::Always);
        let caller = [0; 32];
        let deadline = Instant::now() + Duration::from_millis(1500);
        while Instant::now() < deadline {
            let charge = Charge {
                key: [1; 32],
                rule: &rule,
                cost: 1,
            };
            store.check(caller, &[charge]).await.unwrap();
        }
        let prefix = store.key_prefix(caller);
        let slots: usize = redis::cmd("ZCARD")
            .arg(format!("{prefix}:{}:events", hex(&[1; 32])))
            .query_async(&mut conn)
            .await
            .unwrap();
        assert!((1..=66).contains(&slots), "{slots}");
    }

    // The script must make the same decisions as the reference model. Redis
    // uses its own clock, so time stands still within each sequence.
    #[test]
    fn script_matches_the_model() {
        use crate::store::model::{self, Model};
        use proptest::test_runner::{Config, TestRunner};
        if std::env::var("TEST_REDIS_URL").is_err() {
            return;
        }
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let window = 60_000;
        let rules = model::rules(window);
        let mut runner = TestRunner::new(Config::with_cases(40));
        runner
            .run(&model::ops(window), |ops| {
                runtime.block_on(async {
                    let (mut store, _) = connect().await.unwrap();
                    store.max_caller_buckets = 4;
                    let mut model = Model::new(window, usize::MAX, 4);
                    for op in &ops {
                        let charges = model::charges(op, &rules);
                        let got = store.check(model::caller(op.caller), &charges).await;
                        let expected = model.check(op, &rules, 0);
                        assert_eq!(got.as_ref().err(), expected.as_ref().err(), "{op:?}");
                        if let Ok(at) = got {
                            let refunds = model::refunds(op, window);
                            store.refund(model::caller(op.caller), &refunds, at).await;
                            model.refund(op, 0, &model::refund_costs(op));
                        }
                    }
                });
                Ok(())
            })
            .unwrap();
    }
}
