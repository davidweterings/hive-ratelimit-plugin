//! Microsoft Entra authentication for Azure Managed Redis.
use std::{env, sync::Arc, time::Duration};

use azure_core::{
    credentials::{Secret, TokenCredential},
    time::OffsetDateTime,
};
use azure_identity::{
    ClientSecretCredential, ManagedIdentityCredential, ManagedIdentityCredentialOptions,
    UserAssignedId, WorkloadIdentityCredential,
};
use redis::BasicAuth;
use serde::Deserialize;

use super::{Token, TokenSource};

/// Where the Azure identity comes from. Each variant reads its settings from
/// the standard `AZURE_*` environment variables.
#[derive(Default, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Credential {
    /// A managed identity. Set `AZURE_CLIENT_ID` for a user-assigned one.
    #[default]
    ManagedIdentity,
    /// Workload identity federation, as used on Kubernetes.
    WorkloadIdentity,
    /// An app registration with a client secret.
    ClientSecret,
}

/// The `redis.auth` options for `provider: azure_entra`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    /// The principal's object ID, which Azure Managed Redis uses as the
    /// username.
    object_id: String,
    #[serde(default)]
    credential: Credential,
}

/// Fetches Entra tokens for the Redis scope.
pub(super) struct Azure {
    object_id: String,
    credential: Arc<dyn TokenCredential>,
}

impl Config {
    /// Validates the options and creates the Azure credential.
    pub(super) fn build(self) -> Result<Azure, &'static str> {
        if self.object_id.trim().is_empty() {
            return Err("Microsoft Entra requires the principal object_id");
        }
        let credential: Arc<dyn TokenCredential> = match self.credential {
            Credential::ManagedIdentity => {
                let options = ManagedIdentityCredentialOptions {
                    user_assigned_id: env::var("AZURE_CLIENT_ID")
                        .ok()
                        .map(UserAssignedId::ClientId),
                    ..Default::default()
                };
                ManagedIdentityCredential::new(Some(options))
                    .map_err(|_| "Cannot configure Azure managed identity")?
            }
            Credential::WorkloadIdentity => WorkloadIdentityCredential::new(None)
                .map_err(|_| "Cannot configure Azure workload identity")?,
            Credential::ClientSecret => ClientSecretCredential::new(
                &env::var("AZURE_TENANT_ID").map_err(|_| "Missing AZURE_TENANT_ID")?,
                env::var("AZURE_CLIENT_ID").map_err(|_| "Missing AZURE_CLIENT_ID")?,
                Secret::new(
                    env::var("AZURE_CLIENT_SECRET").map_err(|_| "Missing AZURE_CLIENT_SECRET")?,
                ),
                None,
            )
            .map_err(|_| "Cannot configure Azure client secret credential")?,
        };
        Ok(Azure {
            object_id: self.object_id,
            credential,
        })
    }
}

#[hive_router::async_trait]
impl TokenSource for Azure {
    async fn token(&self) -> Result<Token, &'static str> {
        let token = self
            .credential
            .get_token(&["https://redis.azure.com/.default"], None)
            .await
            .map_err(|_| "Cannot obtain Microsoft Entra Redis token")?;
        let now = OffsetDateTime::now_utc();
        let ttl = Duration::try_from(token.expires_on - now).unwrap_or_default();
        if ttl < Duration::from_secs(1) {
            return Err("Microsoft Entra Redis token expired");
        }
        // Azure advises refreshing at least 3 minutes before expiry. Pick a
        // time between 3.5 and 4.5 minutes early, inside the SDK's 5-minute
        // refresh window. Routers that share an identity then refresh at
        // different times.
        let lead = Duration::from_secs(210 + u64::from(now.nanosecond() % 60));
        Ok(Token {
            auth: BasicAuth::new(self.object_id.clone(), token.token.secret().to_owned()),
            refresh_after: Some(ttl - lead.min(ttl / 3)),
        })
    }
}
