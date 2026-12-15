use std::{borrow::Cow, path::PathBuf, time::Duration};

use redis::{
    Client, ErrorKind, RedisResult, Script, ServerErrorKind, TlsCertificates,
    aio::{ConnectionLike, ConnectionManager, ConnectionManagerConfig},
    cluster::ClusterClient,
    cluster_async::ClusterConnection,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::{sync::OnceCell, time::timeout};

use crate::store::{Charge, Denial, Key};

#[cfg(any(feature = "aws-iam", feature = "azure-entra", feature = "gcp-iam"))]
mod auth;

const WINDOW: &str = include_str!("window.lua");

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
        proxy: bool,
    },
    Cluster {
        client: Box<ClusterClient>,
        connection: OnceCell<ClusterConnection>,
    },
}

pub struct Redis {
    endpoint: Endpoint,
    script: Script,
    prefix: String,
    timeout: Duration,
}

impl Redis {
    pub fn new(config: RedisConfig) -> Result<Self, Box<dyn std::error::Error>> {
        let url =
            std::env::var(&config.url_env).map_err(|_| "Missing Redis URL environment variable")?;
        Self::from_url(config, &url)
    }

    fn from_url(config: RedisConfig, url: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let timeout = Duration::from_millis(config.timeout_ms.unwrap_or(500));
        if config.prefix.trim().is_empty() || timeout.is_zero() {
            return Err("Redis prefix must be nonempty and timeout_ms must be positive".into());
        }
        if config.mode != Mode::Standalone && config.prefix.contains(['{', '}']) {
            return Err("Cluster and proxy prefixes must not contain Redis hash tags".into());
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
                    proxy: config.mode == Mode::Proxy,
                }
            }
        };
        Ok(Self {
            endpoint,
            script: Script::new(WINDOW),
            prefix: config.prefix,
            timeout,
        })
    }

    pub async fn check(&self, caller: Key, charges: &[Charge<'_>]) -> Result<(), Denial> {
        match timeout(self.timeout, self.execute(caller, charges)).await {
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(i)) if i <= charges.len() => Err(Denial::Exceeded(i - 1)),
            Ok(Err(err)) => {
                hive_router::tracing::debug!(kind = ?err.kind(), "Redis rate limit check failed");
                Err(Denial::Unavailable)
            }
            _ => Err(Denial::Unavailable),
        }
    }

    fn key_prefix(&self, caller: Key) -> Cow<'_, str> {
        if matches!(self.endpoint, Endpoint::Direct { proxy: false, .. }) {
            // Preserve existing standalone quotas across upgrades.
            return Cow::Borrowed(&self.prefix);
        }
        // Every field and identity argument in this operation must use the same
        // hash slot. Scope the caller digest to the prefix instead of exposing
        // a stable identifier across tenants or pinning all callers to one slot.
        let tag = Sha256::new()
            .chain_update(&self.prefix)
            .chain_update(caller)
            .finalize();
        Cow::Owned(format!("{}:{{{tag:x}}}", self.prefix))
    }

    async fn execute(&self, caller: Key, charges: &[Charge<'_>]) -> RedisResult<usize> {
        let prefix = self.key_prefix(caller);
        let mut keys = Vec::with_capacity(charges.len() * 2);
        let mut args = Vec::with_capacity(charges.len() * 3);
        for c in charges {
            let hash = c.key.iter().fold(String::with_capacity(64), |mut s, b| {
                use std::fmt::Write;
                write!(s, "{b:02x}").unwrap();
                s
            });
            keys.push(format!("{prefix}:{hash}:events"));
            keys.push(format!("{prefix}:{hash}:counts"));
            args.extend([c.cost, c.rule.max, c.rule.window.as_millis() as u64]);
        }
        match &self.endpoint {
            Endpoint::Direct {
                client,
                settings,
                connection,
                proxy,
            } => {
                let mut conn = connection
                    .get_or_try_init(|| client.get_connection_manager_with_config(settings.clone()))
                    .await?
                    .clone();
                if *proxy {
                    self.invoke_tagged(&mut conn, &keys, &args).await
                } else {
                    self.script
                        .key(keys)
                        .arg(args)
                        .invoke_async(&mut conn)
                        .await
                }
            }
            Endpoint::Cluster { client, connection } => {
                let mut conn = connection
                    .get_or_try_init(|| client.get_async_connection())
                    .await?
                    .clone();
                self.invoke_tagged(&mut conn, &keys, &args).await
            }
        }
    }

    async fn invoke_tagged(
        &self,
        conn: &mut impl ConnectionLike,
        keys: &[String],
        args: &[u64],
    ) -> RedisResult<usize> {
        // SCRIPT LOAD has no key to route by and can fan out to the whole
        // cluster. EVAL after NOSCRIPT executes and caches on the owner only.
        let run = |cmd, script: &str| {
            let mut command = redis::cmd(cmd);
            command.arg(script).arg(keys.len()).arg(keys).arg(args);
            command
        };
        match run("EVALSHA", self.script.get_hash())
            .query_async(conn)
            .await
        {
            Err(e) if e.kind() == ErrorKind::Server(ServerErrorKind::NoScript) => {
                run("EVAL", WINDOW).query_async(conn).await
            }
            result => result,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(mode: Mode, prefix: &str) -> RedisConfig {
        RedisConfig {
            mode,
            prefix: prefix.to_owned(),
            timeout_ms: None,
            url_env: "TEST_REDIS_URL".to_owned(),
            ca_cert_path: None,
            #[cfg(any(feature = "aws-iam", feature = "azure-entra", feature = "gcp-iam"))]
            auth: None,
        }
    }

    #[test]
    fn existing_configuration_keeps_untagged_keys() {
        let old = serde_json::from_str(r#"{"prefix":"old","url_env":"REDIS"}"#).unwrap();
        let store = Redis::from_url(old, "redis://localhost").unwrap();
        assert_eq!(store.key_prefix([1; 32]), "old");
        assert_eq!(store.key_prefix([2; 32]), "old");
    }

    #[test]
    fn cluster_and_proxy_share_one_tag_per_caller_and_namespace() {
        let url = "rediss://localhost";
        let cluster = Redis::from_url(config(Mode::Cluster, "graph"), url).unwrap();
        let proxy = Redis::from_url(config(Mode::Proxy, "graph"), url).unwrap();
        let other = Redis::from_url(config(Mode::Cluster, "other"), url).unwrap();
        let tag = cluster.key_prefix([1; 32]);
        assert!(tag.starts_with("graph:{") && tag.ends_with('}'));
        assert_eq!(tag, proxy.key_prefix([1; 32]));
        assert_ne!(tag, cluster.key_prefix([2; 32]));
        assert_ne!(
            tag.split_once(':').unwrap().1,
            other.key_prefix([1; 32]).split_once(':').unwrap().1
        );
    }

    #[test]
    fn reject_fixed_hash_tags_and_plaintext_with_a_ca_file() {
        for mode in [Mode::Cluster, Mode::Proxy] {
            assert!(Redis::from_url(config(mode, "{fixed}"), "redis://localhost").is_err());
        }
        let mut cfg = config(Mode::Cluster, "graph");
        cfg.ca_cert_path = Some("ca.pem".into());
        let error = Redis::from_url(cfg, "redis://localhost").err().unwrap();
        assert!(error.to_string().contains("rediss://"));
    }
}
