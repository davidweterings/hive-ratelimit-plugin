//! Counters shared through Redis or Valkey.
//!
//! Each check runs one Lua script that charges every bucket of an operation
//! or none of them. All keys of a caller share a hash tag, so the script
//! works the same on a single server, a cluster or a proxy.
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

use hive_router::opentelemetry::KeyValue;

use crate::{
    metrics::Metrics,
    schema::ChargeMode,
    store::{Charge, Denial, Key, Refund},
};

#[cfg(any(feature = "aws-iam", feature = "azure-entra", feature = "gcp-iam"))]
mod auth;

const CHECK_SCRIPT: &str = include_str!("window.lua");
const REFUND_SCRIPT: &str = include_str!("refund.lua");

// The cache of full buckets is split into shards by caller. Each shard has a
// fixed size, so a flood of distinct buckets can't grow it.
const FULL_BUCKET_SHARDS: usize = 64;
const FULL_BUCKETS_PER_SHARD: usize = 1024;

/// For each full bucket, when it can take charges again, and the limit it
/// was full at.
type FullBuckets = HashMap<Key, (Instant, u64)>;

/// The `redis` options in Router YAML.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisConfig {
    /// The environment variable that holds the Redis URL. The URL can hold
    /// a password, so it is never written in YAML.
    url_env: String,
    /// The start of every key. Use one prefix per graph and environment.
    prefix: String,
    /// The time allowed for each Redis call, including connecting. Defaults
    /// to 500.
    timeout_ms: Option<u64>,
    #[serde(default)]
    mode: Mode,
    /// A PEM file of CA certificates to trust, for a private CA.
    ca_cert_path: Option<PathBuf>,
    /// Token authentication through a cloud provider.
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

/// How to reach Redis.
#[derive(Clone, Copy, Default, Deserialize, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Mode {
    /// One server, or one endpoint without slot restrictions.
    #[default]
    Standalone,
    /// A Redis Cluster. The URL is a seed for discovering the nodes.
    Cluster,
    /// A proxy that routes requests itself but rejects keys that span slots.
    Proxy,
}

/// A connection, opened on first use.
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

/// The Redis store.
pub struct Redis {
    endpoint: Endpoint,
    check_script: Script,
    refund_script: Script,
    prefix: String,
    timeout: Duration,
    max_caller_buckets: u64,
    /// Buckets that Redis reported full. Rejects callers who are already
    /// over a limit without a round trip to Redis.
    full_buckets: Box<[Mutex<FullBuckets>]>,
    pub metrics: Arc<Metrics>,
}

impl Redis {
    /// Creates the store, reading the URL from the environment. Doesn't
    /// connect until the first check.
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

    /// Like [`Redis::new`], with the URL given directly.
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
            .map(|auth| auth.into_provider(url, timeout))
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
            check_script: Script::new(CHECK_SCRIPT),
            refund_script: Script::new(REFUND_SCRIPT),
            prefix: config.prefix,
            timeout,
            max_caller_buckets: 1_000,
            full_buckets: (0..FULL_BUCKET_SHARDS).map(|_| Mutex::default()).collect(),
            metrics: Arc::new(Metrics::disabled()),
        })
    }

    /// Charges an operation if every bucket has room, or charges nothing.
    /// Returns the Redis server time of the charge, for refunds.
    pub async fn check(&self, caller: Key, charges: &[Charge<'_>]) -> Result<u64, Denial> {
        if let Some(i) = self.cached_denial(caller, charges) {
            self.metrics.cached_denials.add(1, &[]);
            return Err(Denial::Exceeded(i));
        }
        let keys = self.keys(caller, charges.iter().map(|c| c.key));
        let mut args = vec![self.max_caller_buckets];
        for c in charges {
            args.extend([c.cost, c.rule.max, c.rule.window.as_millis() as u64]);
        }
        let sent = Instant::now();
        let result = timeout(
            self.timeout,
            self.run::<Vec<i64>>(CHECK_SCRIPT, &self.check_script, &keys, &args),
        )
        .await;
        self.record_duration("check", &result, sent);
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
                // Refunds can free quota early, so only cache buckets of rules
                // that always keep their charge.
                if free > now && c.rule.charge == ChargeMode::Always {
                    let until = sent + Duration::from_millis((free - now) as u64);
                    self.remember_full(caller, c.key, c.rule.max, until);
                }
                Err(Denial::Exceeded(i as usize - 1))
            }
            _ => Err(Denial::Unavailable),
        }
    }

    /// Gives back units charged at server time `at`.
    ///
    /// A failed refund is logged and the charge stays. This errs on the side
    /// of limiting.
    pub async fn refund(&self, caller: Key, refunds: &[Refund], at: u64) {
        let keys = self.keys(caller, refunds.iter().map(|r| r.key));
        let mut args = vec![at];
        for r in refunds {
            args.extend([r.cost, r.window.as_millis() as u64]);
        }
        let sent = Instant::now();
        let result = timeout(
            self.timeout,
            self.run::<i64>(REFUND_SCRIPT, &self.refund_script, &keys, &args),
        )
        .await;
        self.record_duration("refund", &result, sent);
        if !matches!(result, Ok(Ok(_))) {
            hive_router::tracing::debug!("Redis rate limit refund failed");
        }
    }

    /// Records how long a script call took, and whether it succeeded.
    fn record_duration<T, E>(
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
        self.metrics.redis_duration.record(
            sent.elapsed().as_secs_f64(),
            &[
                KeyValue::new("script", script),
                KeyValue::new("result", outcome),
            ],
        );
    }

    /// Locks the caller's shard of the full bucket cache.
    fn lock_full_buckets(&self, caller: Key) -> std::sync::MutexGuard<'_, FullBuckets> {
        self.full_buckets[caller[0] as usize % FULL_BUCKET_SHARDS]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// The index of the first charge whose bucket is known to be full at the
    /// same limit. A reload that changes the limit ignores the cached entry.
    fn cached_denial(&self, caller: Key, charges: &[Charge<'_>]) -> Option<usize> {
        let now = Instant::now();
        let full = self.lock_full_buckets(caller);
        charges.iter().position(|c| {
            full.get(&c.key)
                .is_some_and(|&(until, max)| until > now && max == c.rule.max)
        })
    }

    /// Caches a full bucket until `until`. When the shard is full, expired
    /// entries are dropped first. If it is still full, the bucket isn't
    /// cached.
    fn remember_full(&self, caller: Key, key: Key, max: u64, until: Instant) {
        let mut full = self.lock_full_buckets(caller);
        if full.len() >= FULL_BUCKETS_PER_SHARD {
            let now = Instant::now();
            full.retain(|_, (until, _)| *until > now);
        }
        if full.len() < FULL_BUCKETS_PER_SHARD {
            full.insert(key, (until, max));
        }
    }

    /// The start of every key for a caller: `<prefix>:{<hash>}`.
    // All keys of a caller share one hash tag. An operation's buckets then
    // stay in one cluster slot for an atomic check, while different callers
    // spread across slots. The hash includes the prefix, so the tags of one
    // caller under different prefixes can't be linked.
    fn key_prefix(&self, caller: Key) -> String {
        let digest = Sha256::new()
            .chain_update(&self.prefix)
            .chain_update(caller)
            .finalize();
        format!("{}:{{{digest:x}}}", self.prefix)
    }

    /// The keys for a script call: the caller's index of live buckets, then
    /// two keys per bucket. `events` holds slot expiries and `counts` holds
    /// the units per slot.
    fn keys(&self, caller: Key, buckets: impl ExactSizeIterator<Item = Key>) -> Vec<String> {
        let prefix = self.key_prefix(caller);
        let mut keys = Vec::with_capacity(buckets.len() * 2 + 1);
        keys.push(format!("{prefix}:caller"));
        for key in buckets {
            let hash = hex(&key);
            keys.push(format!("{prefix}:{hash}:events"));
            keys.push(format!("{prefix}:{hash}:counts"));
        }
        keys
    }

    /// Runs a script on the endpoint, connecting first if needed.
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

/// Runs a script by hash, sending the source only if the server doesn't have
/// it cached.
// SCRIPT LOAD has no key to route by and can go to the whole cluster. EVAL
// after a NOSCRIPT error runs and caches the script on the owning node only.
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

/// Formats a key as lowercase hex.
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
        // Parallel tests can read the same clock value. Keep their keys apart.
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
    async fn script_survives_partial_eviction() {
        let Some((store, mut conn)) = connect().await else {
            return;
        };
        let rule = rule(2, Duration::from_secs(60), ChargeMode::Errors);
        let charge = |id| Charge {
            key: [id; 32],
            rule: &rule,
            cost: 1,
        };
        let caller = [0; 32];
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
        assert!(store.cached_denial(caller, &[charge(&always)]).is_some());
        // Delete the bucket in Redis. The local cache still denies it.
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
        assert!(store.cached_denial(caller, &[charge(&raised)]).is_none());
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
