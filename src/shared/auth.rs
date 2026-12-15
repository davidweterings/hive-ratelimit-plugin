//! Redis requests a stream per connection, including newly discovered shards.
//! Keep the SDK and refresh state per store so a cluster only renews once.
use std::{pin::Pin, sync::Arc, time::Duration};

use futures_util::{Stream, stream};
use redis::{
    BasicAuth, ConnectionAddr, ErrorKind, IntoConnectionInfo, RedisResult,
    StreamingCredentialsProvider,
};
use serde::Deserialize;
use tokio::{
    sync::Mutex,
    time::{Instant, sleep_until, timeout},
};

#[cfg(feature = "aws-iam")]
mod aws;
#[cfg(feature = "azure-entra")]
mod azure;
#[cfg(feature = "gcp-iam")]
mod gcp;

#[derive(Deserialize)]
#[serde(tag = "provider", rename_all = "snake_case")]
pub(super) enum Config {
    #[cfg(feature = "aws-iam")]
    AwsIam(aws::Config),
    #[cfg(feature = "azure-entra")]
    AzureEntra(azure::Config),
    #[cfg(feature = "gcp-iam")]
    GcpIam(gcp::Config),
}

impl Config {
    pub(super) fn provider(self, url: &str, timeout: Duration) -> Result<Provider, &'static str> {
        let info = url
            .into_connection_info()
            .map_err(|_| "Invalid Redis URL")?;
        if !matches!(
            info.addr(),
            ConnectionAddr::TcpTls {
                insecure: false,
                ..
            }
        ) {
            return Err("Redis token authentication requires verified TLS (rediss://)");
        }
        let settings = info.redis_settings();
        if settings.username().is_some() || settings.password().is_some() {
            return Err("Omit username and password from the Redis URL when using redis.auth");
        }
        let source: Box<dyn Source> = match self {
            #[cfg(feature = "aws-iam")]
            Self::AwsIam(config) => Box::new(config.build()?),
            #[cfg(feature = "azure-entra")]
            Self::AzureEntra(config) => Box::new(config.build()?),
            #[cfg(feature = "gcp-iam")]
            Self::GcpIam(config) => Box::new(config.build()?),
        };
        Ok(Provider::new(source, timeout))
    }
}

struct Token {
    auth: BasicAuth,
    // None means authentication is only required when opening a connection.
    refresh_after: Option<Duration>,
}

#[hive_router::async_trait]
trait Source: Send + Sync {
    // Only static messages cross this boundary. SDK errors can include credentials.
    async fn token(&self) -> Result<Token, &'static str>;
}

type Credentials = Result<BasicAuth, &'static str>;

struct Cache {
    source: Box<dyn Source>,
    timeout: Duration,
    cached: Option<(Credentials, Instant)>,
    retry: Duration,
}

impl Cache {
    async fn next(&mut self) -> (Credentials, Option<Instant>) {
        if let Some((result, at)) = &self.cached
            && *at > Instant::now()
        {
            return (result.clone(), Some(*at));
        }

        let fetched = timeout(self.timeout, self.source.token())
            .await
            .unwrap_or(Err("Redis credential request timed out"))
            .and_then(|token| {
                if token.auth.password().is_empty() {
                    return Err("Redis credential provider returned an empty token");
                }
                Ok(token)
            });
        let (result, delay) = match fetched {
            Ok(token) => {
                self.retry = Duration::from_secs(1);
                (Ok(token.auth), token.refresh_after)
            }
            Err(message) => {
                // Share the backoff across all subscriptions and reconnects.
                let retry = self.retry;
                self.retry = (retry * 2).min(Duration::from_secs(30));
                (Err(message), Some(retry))
            }
        };
        let at = delay.map(|d| Instant::now() + d);
        self.cached = at.map(|at| (result.clone(), at));
        (result, at)
    }
}

pub(super) struct Provider(Arc<Mutex<Cache>>);

impl Provider {
    fn new(source: Box<dyn Source>, timeout: Duration) -> Self {
        Self(Arc::new(Mutex::new(Cache {
            source,
            timeout,
            cached: None,
            retry: Duration::from_secs(1),
        })))
    }
}

impl StreamingCredentialsProvider for Provider {
    fn subscribe(&self) -> Pin<Box<dyn Stream<Item = RedisResult<BasicAuth>> + Send + 'static>> {
        let state = (self.0.clone(), Some(Instant::now()));
        Box::pin(stream::unfold(state, |(cache, next)| async move {
            match next {
                Some(at) if at > Instant::now() => sleep_until(at).await,
                Some(_) => (),
                // Memorystore keeps authenticated connections alive past expiry.
                // redis-rs drops the subscription when the connection closes.
                None => std::future::pending().await,
            }
            let (result, next) = cache.lock().await.next().await;
            let auth = result.map_err(|message| (ErrorKind::AuthenticationFailed, message).into());
            Some((auth, (cache, next)))
        }))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures_util::StreamExt;
    use tokio::time::advance;

    use super::*;

    struct Mock {
        calls: AtomicUsize,
        refresh: bool,
    }

    #[hive_router::async_trait]
    impl Source for Mock {
        async fn token(&self) -> Result<Token, &'static str> {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            if self.refresh {
                match call {
                    1 => return Err("unavailable"),
                    2 => std::future::pending().await,
                    _ => (),
                }
            }
            Ok(Token {
                auth: BasicAuth::new("tester".to_owned(), format!("secret-{call}")),
                refresh_after: self.refresh.then_some(Duration::from_secs(60)),
            })
        }
    }

    fn mock(refresh: bool) -> Provider {
        Provider::new(
            Box::new(Mock {
                calls: AtomicUsize::new(0),
                refresh,
            }),
            Duration::from_secs(3),
        )
    }

    #[tokio::test(start_paused = true)]
    async fn shards_share_refresh_and_backoff_and_recover_after_timeouts() {
        let provider = mock(true);
        let mut shard = provider.subscribe();
        let mut other = provider.subscribe();
        let auth = shard.next().await.unwrap().unwrap();
        assert_eq!(auth.password(), "secret-0");
        assert!(!format!("{auth:?}").contains("secret-0"));
        advance(Duration::from_secs(59)).await;
        assert_eq!(other.next().await.unwrap().unwrap().password(), "secret-0");
        advance(Duration::from_secs(1)).await;
        for stream in [&mut shard, &mut other, &mut provider.subscribe()] {
            let error = stream.next().await.unwrap().unwrap_err();
            assert_eq!(error.kind(), ErrorKind::AuthenticationFailed);
            assert!(!error.to_string().contains("secret-0"));
        }
        let now = Instant::now();
        let error = shard.next().await.unwrap().unwrap_err();
        assert!(error.to_string().contains("timed out"));
        assert!(now.elapsed() >= Duration::from_secs(4));
        let now = Instant::now();
        assert_eq!(shard.next().await.unwrap().unwrap().password(), "secret-3");
        assert!(now.elapsed() >= Duration::from_secs(2));
        assert_eq!(other.next().await.unwrap().unwrap().password(), "secret-3");
        assert_eq!(
            provider
                .subscribe()
                .next()
                .await
                .unwrap()
                .unwrap()
                .password(),
            "secret-3"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn connect_only_tokens_rely_on_the_sdk_for_expiration() {
        let provider = mock(false);
        let mut stream = provider.subscribe();
        assert_eq!(stream.next().await.unwrap().unwrap().password(), "secret-0");
        assert!(
            timeout(Duration::from_secs(7200), stream.next())
                .await
                .is_err()
        );
        assert_eq!(
            provider
                .subscribe()
                .next()
                .await
                .unwrap()
                .unwrap()
                .password(),
            "secret-1"
        );
    }

    #[cfg(feature = "aws-iam")]
    #[test]
    fn require_tls_and_reject_mixed_credentials_without_echoing_them() {
        let parse = || {
            serde_json::from_value::<Config>(serde_json::json!({
                "provider": "aws_iam", "service": "elasticache", "region": "us-east-1",
                "username": "limiter", "resource": "catalog"
            }))
            .unwrap()
        };
        for url in [
            "redis://example.org",
            "rediss://example.org/#insecure",
            "rediss://secret@example.org",
            "rediss://:secret@example.org",
        ] {
            let error = parse().provider(url, Duration::from_secs(1)).err().unwrap();
            assert!(!error.contains("secret"));
        }
        assert!(
            parse()
                .provider("rediss://example.org", Duration::from_secs(1))
                .is_ok()
        );
    }

    #[test]
    fn accept_only_compiled_providers_and_reject_inline_secrets() {
        use serde_json::{from_value, json};
        for (mut config, enabled) in [
            (
                json!({
                    "provider": "aws_iam", "service": "memorydb", "region": "eu-west-1",
                    "resource": "catalog", "username": "limiter"
                }),
                cfg!(feature = "aws-iam"),
            ),
            (
                json!({
                    "provider": "azure_entra", "object_id": "00000000-0000-0000-0000-000000000001"
                }),
                cfg!(feature = "azure-entra"),
            ),
            (json!({"provider": "gcp_iam"}), cfg!(feature = "gcp-iam")),
            (json!({"provider": "unknown"}), false),
        ] {
            assert_eq!(from_value::<Config>(config.clone()).is_ok(), enabled);
            config["token"] = json!("inline");
            assert!(from_value::<Config>(config).is_err());
        }
    }
}
