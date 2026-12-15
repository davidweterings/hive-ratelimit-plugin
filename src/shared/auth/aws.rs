//! IAM authentication for Amazon ElastiCache and MemoryDB.
//!
//! The token is a presigned SigV4 request, made locally from the AWS
//! credentials. No AWS service is called to create it.
use std::time::{Duration, SystemTime};

use aws_config::{Region, default_provider::credentials::DefaultCredentialsChain};
use aws_credential_types::{Credentials, provider::ProvideCredentials};
use aws_sigv4::{
    http_request::{SignableBody, SignableRequest, SignatureLocation, SigningSettings, sign},
    sign::v4,
};
use hive_router::http::Request;
use redis::BasicAuth;
use serde::Deserialize;
use tokio::sync::OnceCell;

use super::{Token, TokenSource};

/// The AWS service that hosts the cache.
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Service {
    Elasticache,
    ElasticacheServerless,
    Memorydb,
}

/// The `redis.auth` options for `provider: aws_iam`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    service: Service,
    region: String,
    /// The replication group ID, serverless cache name or MemoryDB cluster
    /// name, in lowercase.
    resource: String,
    /// The IAM-enabled Redis user.
    username: String,
}

/// Signs tokens with credentials from the AWS SDK's default chain.
pub(super) struct Aws {
    config: Config,
    chain: OnceCell<DefaultCredentialsChain>,
}

impl Config {
    /// Validates the options. AWS credentials are loaded later, on first
    /// use.
    pub(super) fn build(self) -> Result<Aws, &'static str> {
        let valid = |s: &str| {
            !s.is_empty()
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        if !valid(&self.resource) || !valid(&self.region) {
            return Err(
                "AWS IAM needs a region and lowercase cache or cluster name, without a DNS suffix",
            );
        }
        if self.username.is_empty() || self.username.contains(char::is_whitespace) {
            return Err("Invalid AWS IAM Redis username");
        }
        Ok(Aws {
            config: self,
            chain: OnceCell::new(),
        })
    }

    /// Signs a token that is valid for 15 minutes. A new one is due after
    /// 80% of that time, or of the time the AWS credentials have left if that
    /// is shorter.
    fn sign(&self, creds: Credentials, now: SystemTime) -> Result<Token, &'static str> {
        const SIGN_ERROR: &str = "Failed to sign AWS IAM Redis token";
        const LIFETIME: Duration = Duration::from_secs(900);
        let ttl = match creds.expiry() {
            Some(expiry) => expiry.duration_since(now).unwrap_or_default().min(LIFETIME),
            None => LIFETIME,
        };
        if ttl < Duration::from_secs(1) {
            return Err("AWS credentials expired");
        }

        // The signed URI, without its scheme, is the Redis password. This
        // request is never sent. The host is the resource ID, not a DNS name.
        let mut uri =
            url::Url::parse(&format!("http://{}/", self.resource)).map_err(|_| SIGN_ERROR)?;
        uri.query_pairs_mut()
            .append_pair("Action", "connect")
            .append_pair("User", &self.username);
        if matches!(self.service, Service::ElasticacheServerless) {
            uri.query_pairs_mut()
                .append_pair("ResourceType", "ServerlessCache");
        }
        let service = match self.service {
            Service::Elasticache | Service::ElasticacheServerless => "elasticache",
            Service::Memorydb => "memorydb",
        };
        let mut settings = SigningSettings::default();
        settings.signature_location = SignatureLocation::QueryParams;
        settings.expires_in = Some(LIFETIME);
        let identity = creds.into();
        let params = v4::SigningParams::builder()
            .identity(&identity)
            .region(&self.region)
            .name(service)
            .time(now)
            .settings(settings)
            .build()
            .map_err(|_| SIGN_ERROR)?
            .into();
        let request = SignableRequest::new(
            "GET",
            uri.as_str(),
            std::iter::empty(),
            SignableBody::Bytes(&[]),
        )
        .map_err(|_| SIGN_ERROR)?;
        let (instructions, _) = sign(request, &params).map_err(|_| SIGN_ERROR)?.into_parts();
        let mut signed = Request::builder()
            .uri(uri.as_str())
            .body(())
            .map_err(|_| SIGN_ERROR)?;
        instructions.apply_to_request_http1x(&mut signed);
        let signed = signed.uri().to_string();
        let password = signed.strip_prefix("http://").ok_or(SIGN_ERROR)?;
        Ok(Token {
            auth: BasicAuth::new(self.username.clone(), password.to_owned()),
            refresh_after: Some(ttl * 4 / 5),
        })
    }
}

#[hive_router::async_trait]
impl TokenSource for Aws {
    async fn token(&self) -> Result<Token, &'static str> {
        let chain = self
            .chain
            .get_or_init(|| {
                DefaultCredentialsChain::builder()
                    .region(Region::new(self.config.region.clone()))
                    .build()
            })
            .await;
        let credentials = chain
            .provide_credentials()
            .await
            .map_err(|_| "Cannot obtain AWS credentials")?;
        self.config.sign(credentials, SystemTime::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(service: Service) -> Config {
        Config {
            service,
            region: "eu-west-1".into(),
            resource: "catalog".into(),
            username: "limiter".into(),
        }
    }

    fn credentials(expiry: Option<SystemTime>) -> Credentials {
        Credentials::new(
            "EXAMPLEKEY",
            "example-secret",
            Some("example/session+token=".into()),
            expiry,
            "unit-test",
        )
    }

    #[test]
    fn signatures_match_botocore_with_temporary_credentials() {
        // Generated independently using botocore's SigV4QueryAuth, GET,
        // Action=connect&User=limiter and an expiry of 900 seconds.
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_704_067_200);
        for (service, signature) in [
            (
                Service::Elasticache,
                "cf6756772821c53d5436be49e41409b76ab5d35899ba341a70c6c7025506f816",
            ),
            (
                Service::ElasticacheServerless,
                "4873ca7c511e947ad6cb09cb2c48e3f50324e2f1736340d88dbb98c538c0f9d9",
            ),
            (
                Service::Memorydb,
                "64157a07a4d122b93b3b3c5ece77d915894fda8fcdb5135d7a2cea59e56f4552",
            ),
        ] {
            let serverless = matches!(service, Service::ElasticacheServerless);
            let token = config(service).sign(credentials(None), now).unwrap();
            assert_eq!(token.refresh_after, Some(Duration::from_secs(720)));
            assert_eq!(token.auth.username(), "limiter");
            let password = token.auth.password();
            assert!(password.starts_with("catalog/?Action=connect&User=limiter&"));
            assert_eq!(
                password.contains("&ResourceType=ServerlessCache"),
                serverless
            );
            assert!(password.contains("X-Amz-Security-Token=example%2Fsession%2Btoken%3D"));
            assert!(password.contains(&format!("X-Amz-Signature={signature}")));
        }
    }

    #[test]
    fn session_expiry_caps_the_refresh_interval() {
        let config = config(Service::Elasticache);
        let now = SystemTime::now();
        let expiry = now + Duration::from_secs(100);
        let token = config.sign(credentials(Some(expiry)), now).unwrap();
        assert_eq!(token.refresh_after, Some(Duration::from_secs(80)));
        assert!(config.sign(credentials(Some(now)), now).is_err());
    }

    #[test]
    fn reject_endpoint_in_place_of_logical_resource_id() {
        let mut config = config(Service::Elasticache);
        config.resource = "catalog.example.com".into();
        assert!(config.build().is_err());
    }
}
