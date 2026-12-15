//! IAM authentication for Google Cloud Memorystore.
use google_cloud_auth::credentials::{AccessTokenCredentials, Builder};
use redis::BasicAuth;
use serde::Deserialize;
use tokio::sync::OnceCell;

use super::{Token, TokenSource};

/// The `redis.auth` options for `provider: gcp_iam`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    /// `default`, or the IAM principal's email. Defaults to `default`.
    username: Option<String>,
}

/// Fetches access tokens with Application Default Credentials.
pub(super) struct Gcp {
    username: String,
    credentials: OnceCell<AccessTokenCredentials>,
}

impl Config {
    /// Validates the options. Credentials are loaded later, on first use.
    pub(super) fn build(self) -> Result<Gcp, &'static str> {
        let username = self.username.unwrap_or_else(|| "default".to_owned());
        if username != "default"
            && (!username.contains('@') || username.contains(char::is_whitespace))
        {
            return Err("Memorystore username must be default or the IAM principal email");
        }
        Ok(Gcp {
            username,
            credentials: OnceCell::new(),
        })
    }
}

#[hive_router::async_trait]
impl TokenSource for Gcp {
    async fn token(&self) -> Result<Token, &'static str> {
        // Loading the credentials starts the SDK's background refresh task.
        // Wait until the first protected operation, then rely on the SDK's
        // own token cache.
        let token = self
            .credentials
            .get_or_try_init(|| async {
                Builder::default()
                    .with_scopes(["https://www.googleapis.com/auth/cloud-platform"])
                    .build_access_token_credentials()
                    .map_err(|_| "Cannot configure Google Application Default Credentials")
            })
            .await?
            .access_token()
            .await
            .map_err(|_| "Cannot obtain Google Cloud access token")?;
        Ok(Token {
            auth: BasicAuth::new(self.username.clone(), token.token),
            refresh_after: None,
        })
    }
}
