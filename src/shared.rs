use std::time::Duration;

use redis::{Client, Script, aio::ConnectionManager};
use serde::Deserialize;
use tokio::{sync::OnceCell, time::timeout};

use crate::store::{Charge, Denial};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RedisConfig {
    url_env: String,
    prefix: String,
    timeout_ms: Option<u64>,
}

pub struct Redis {
    client: Client,
    connection: OnceCell<ConnectionManager>,
    script: Script,
    prefix: String,
    timeout: Duration,
}

impl Redis {
    pub fn new(config: RedisConfig) -> Result<Self, Box<dyn std::error::Error>> {
        let url =
            std::env::var(config.url_env).map_err(|_| "Missing Redis URL environment variable")?;
        let client = Client::open(url).map_err(|_| "Invalid Redis URL")?;
        let timeout = Duration::from_millis(config.timeout_ms.unwrap_or(500));
        if config.prefix.trim().is_empty() || timeout.is_zero() {
            return Err("Redis prefix must be nonempty and timeout_ms must be positive".into());
        }
        Ok(Self {
            client,
            connection: OnceCell::new(),
            script: Script::new(include_str!("window.lua")),
            prefix: config.prefix,
            timeout,
        })
    }

    pub async fn check(&self, charges: &[Charge<'_>]) -> Result<(), Denial> {
        match timeout(self.timeout, self.execute(charges)).await {
            Ok(Ok(0)) => Ok(()),
            Ok(Ok(i)) if i <= charges.len() => Err(Denial::Exceeded(i - 1)),
            _ => Err(Denial::Unavailable),
        }
    }

    async fn execute(&self, charges: &[Charge<'_>]) -> redis::RedisResult<usize> {
        let mut connection = self
            .connection
            .get_or_try_init(|| self.client.get_connection_manager())
            .await?
            .clone();
        let mut script = self.script.prepare_invoke();
        for c in charges {
            let hash = c.key.iter().fold(String::with_capacity(64), |mut s, b| {
                use std::fmt::Write;
                write!(s, "{b:02x}").unwrap();
                s
            });
            script
                .key(format!("{}:{hash}:events", self.prefix))
                .key(format!("{}:{hash}:counts", self.prefix))
                .arg(c.cost)
                .arg(c.rule.max)
                .arg(c.rule.window.as_millis() as u64);
        }
        script.invoke_async(&mut connection).await
    }
}
