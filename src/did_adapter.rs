//! 装配单一 did-sdk base，并向 did-sdk 注入 `did:web` resolver。
//!
//! 约定（D-03 / D-05）：
//!
//! - `did-sdk` 使用独立的空 MemoryKeystore；参与方/服务私钥只在 `chain-sdk` 侧；
//! - `did-resolution` 两角色都装配；`vc-wallet` 由 `did-sdk` 自身持有存储；
//! - `resolve_did`（链上记录）由 `chain-sdk` 的三后端实现，**不**委托 did-sdk；
//! - `resolve_did_key` 用 `keyvault-core` 离线解码。

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use did_sdk::keyvault_core::{KeyVault, MemoryKeystore};
use did_sdk::{
    CredentialAnchorProvider, CredentialIssuer, DidResolver, DidSdk, DidSdkConfig, DidSdkError,
    RequestHandler, ServiceCredentialRequest, ServiceIssuedCredential,
    build_did_sdk_with_vault_and_resolver,
};

use crate::config::ChainSdkConfig;
use crate::{ChainSdkError, DidDocument, Ed25519PublicKey, VerificationMethod};

/// `chain-sdk` 需要的 DID 解析能力（可注入 mock 以便测试）。
#[async_trait]
pub(crate) trait DidPort: Send + Sync {
    /// 离线解析 `did:key` 的 Ed25519 公钥。
    fn resolve_did_key(&self, did: &str) -> Result<Ed25519PublicKey, ChainSdkError>;

    /// 通过 HTTPS 解析 `did:web` 文档。
    async fn resolve_did_web(&self, did: &str) -> Result<DidDocument, ChainSdkError>;

    /// 校验选择性披露 VP（holder 签名、challenge、VC 签名、Disclosure 哈希）。
    ///
    /// 锚定查询不在此处执行（由 `chain-sdk` 负责，R1）。
    async fn verify_vp(
        &self,
        presentation: &did_sdk::VerifiablePresentation,
        expected_challenge: &str,
    ) -> Result<did_sdk::VpVerificationResult, ChainSdkError>;

    /// Install the host policy used by did-sdk service issuance.
    fn set_request_handler(&self, handler: Arc<dyn RequestHandler>);

    /// Issue a W3C VC through did-sdk's service credential profile.
    async fn issue_service_vc(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        request: ServiceCredentialRequest,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
    ) -> Result<ServiceIssuedCredential, ChainSdkError>;
}

/// 把 `DidSdkError` 映射为 `ChainSdkError`（selective disclosure 错误保留语义）。
pub(crate) fn map_did_err(error: did_sdk::DidSdkError) -> ChainSdkError {
    use did_sdk::DidSdkError as DE;
    match error {
        DE::DisclosureHashMismatch(name) => {
            let _ = name;
            ChainSdkError::DisclosureHashMismatch
        }
        DE::DisclosureDuplicate(name) => ChainSdkError::DisclosureDuplicate(name),
        DE::DisclosureAmbiguous(message) => ChainSdkError::DisclosureAmbiguous(message),
        DE::DisclosureMissing(message) => ChainSdkError::DisclosureMissing(message),
        DE::SdAlgUnsupported(alg) => ChainSdkError::SdAlgUnsupported(alg),
        DE::UserRejected => ChainSdkError::UserRejected,
        DE::ConfirmationUnavailable => ChainSdkError::ConfirmationUnavailable,
        DE::Timeout => ChainSdkError::Timeout,
        DE::SigningFailed(message) | DE::KeyGenerationFailed(message) => {
            ChainSdkError::SigningFailed(message)
        }
        DE::BackendUnavailable(message) => ChainSdkError::ChainUnavailable(message),
        DE::InvalidArgument(message) => ChainSdkError::InvalidArgument(message),
        DE::KeyNotFound(message) => ChainSdkError::SignerUnavailable(message),
        DE::InvalidPassword => {
            ChainSdkError::SignerUnavailable("did-sdk: invalid keystore password".into())
        }
        DE::InvalidKeyFormat(message) => {
            ChainSdkError::SignerUnavailable(format!("did-sdk: invalid key format: {message}"))
        }
        DE::DecryptionFailed => {
            ChainSdkError::SignerUnavailable("did-sdk: decryption failed".into())
        }
        DE::KeystoreLocked => ChainSdkError::SignerUnavailable("did-sdk: keystore locked".into()),
        DE::Unsupported(message) => ChainSdkError::Unsupported(message),
        DE::ConfigError(message) => ChainSdkError::ConfigError(message),
        other => ChainSdkError::InvalidArgument(format!("did-sdk: {other}")),
    }
}

/// Service-side `did:web` resolver injected into did-sdk.
///
/// Public so hosts can reuse the same timeout/redirect/body-limit policy in
/// their own did-sdk instances (for example for VC verification).
pub struct ChainDidWebResolver {
    http: reqwest::Client,
}

const DID_WEB_TIMEOUT: Duration = Duration::from_secs(10);
const DID_WEB_MAX_BODY_BYTES: usize = 1024 * 1024;

impl ChainDidWebResolver {
    /// Build a resolver with a 10 second timeout and no redirect following.
    pub fn new() -> Result<Self, ChainSdkError> {
        let http = reqwest::Client::builder()
            .timeout(DID_WEB_TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|error| ChainSdkError::ConfigError(format!("build DID resolver: {error}")))?;
        Ok(Self { http })
    }

    async fn fetch(&self, did: &str) -> Result<did_sdk::DidDocument, DidSdkError> {
        let url = did_web_url(did)?;
        let response =
            self.http.get(&url).send().await.map_err(|error| {
                DidSdkError::DidResolutionFailed(format!("fetch {url}: {error}"))
            })?;
        if !response.status().is_success() {
            return Err(DidSdkError::DidResolutionFailed(format!(
                "fetch {url}: HTTP {}",
                response.status()
            )));
        }
        if response
            .content_length()
            .is_some_and(|length| length > DID_WEB_MAX_BODY_BYTES as u64)
        {
            return Err(DidSdkError::DidResolutionFailed(format!(
                "fetch {url}: DID document exceeds {DID_WEB_MAX_BODY_BYTES} bytes"
            )));
        }
        let mut response = response;
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| DidSdkError::DidResolutionFailed(format!("read {url}: {error}")))?
        {
            if body.len().saturating_add(chunk.len()) > DID_WEB_MAX_BODY_BYTES {
                return Err(DidSdkError::DidResolutionFailed(format!(
                    "fetch {url}: DID document exceeds {DID_WEB_MAX_BODY_BYTES} bytes"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        serde_json::from_slice(&body)
            .map_err(|error| DidSdkError::DidResolutionFailed(format!("parse {url}: {error}")))
    }
}

#[async_trait]
impl DidResolver for ChainDidWebResolver {
    async fn resolve_did(&self, did: &str) -> Result<Option<did_sdk::DidDocument>, DidSdkError> {
        if !did.starts_with("did:web:") {
            return Ok(None);
        }
        self.fetch(did).await.map(Some)
    }
}

/// Adapter around the single did-sdk base.
pub(crate) struct DidSdkAdapter {
    sdk: Arc<DidSdk>,
    resolver: Arc<ChainDidWebResolver>,
}

impl DidSdkAdapter {
    /// Build did-sdk for chain-sdk. Service keys stay in chain-sdk's own vault.
    pub(crate) fn build(config: &ChainSdkConfig) -> Result<Self, ChainSdkError> {
        let resolver = Arc::new(ChainDidWebResolver::new()?);
        let base_config = DidSdkConfig {
            vc_storage_path: config.did.vc_storage_path.clone(),
            resolved_password: config.resolved_password.clone(),
            ..Default::default()
        };
        let vault: Arc<dyn KeyVault> = Arc::new(MemoryKeystore::new());
        let sdk = build_did_sdk_with_vault_and_resolver(&base_config, vault, resolver.clone())
            .map_err(|error| ChainSdkError::ConfigError(format!("did-sdk: {error}")))?;
        Ok(Self { sdk, resolver })
    }
}

#[async_trait]
impl DidPort for DidSdkAdapter {
    fn resolve_did_key(&self, did: &str) -> Result<Ed25519PublicKey, ChainSdkError> {
        did_sdk::keyvault_core::crypto::decode_did_key_pubkey(did)
            .map(Ed25519PublicKey)
            .map_err(|error| ChainSdkError::InvalidArgument(format!("did:key: {error}")))
    }

    async fn resolve_did_web(&self, did: &str) -> Result<DidDocument, ChainSdkError> {
        let document = self
            .resolver
            .fetch(did)
            .await
            .map_err(|error| match error {
                DidSdkError::InvalidArgument(message) => {
                    ChainSdkError::InvalidArgument(format!("did:web {did}: {message}"))
                }
                DidSdkError::DidResolutionFailed(message) => {
                    ChainSdkError::NetworkError(format!("did:web {did}: {message}"))
                }
                other => map_did_err(other),
            })?;
        if document.id != did {
            return Err(ChainSdkError::InvalidArgument(format!(
                "did:web document id {} does not match requested {did}",
                document.id
            )));
        }
        Ok(convert_document(document))
    }

    async fn verify_vp(
        &self,
        presentation: &did_sdk::VerifiablePresentation,
        expected_challenge: &str,
    ) -> Result<did_sdk::VpVerificationResult, ChainSdkError> {
        self.sdk
            .verify_vp(presentation, expected_challenge)
            .await
            .map_err(map_did_err)
    }

    fn set_request_handler(&self, handler: Arc<dyn RequestHandler>) {
        self.sdk.set_request_handler(handler);
    }

    async fn issue_service_vc(
        &self,
        issuer: Arc<dyn CredentialIssuer>,
        request: ServiceCredentialRequest,
        anchor: Option<Arc<dyn CredentialAnchorProvider>>,
    ) -> Result<ServiceIssuedCredential, ChainSdkError> {
        self.sdk
            .issue_service_vc(issuer, request, anchor)
            .await
            .map_err(map_did_err)
    }
}

fn did_web_url(did: &str) -> Result<String, did_sdk::DidSdkError> {
    use did_sdk::DidSdkError;
    let rest = did
        .strip_prefix("did:web:")
        .ok_or_else(|| DidSdkError::InvalidArgument(format!("not a did:web: {did}")))?;
    let percent_decode = |value: &str| value.replace("%3A", ":").replace("%3a", ":");
    let mut parts = rest.split(':');
    let host = parts
        .next()
        .ok_or_else(|| DidSdkError::InvalidArgument("empty did:web host".into()))?;
    let host = percent_decode(host);
    if host.is_empty()
        || host.chars().any(|character| {
            matches!(character, '/' | '\\' | '?' | '#' | '@') || character.is_whitespace()
        })
    {
        return Err(DidSdkError::InvalidArgument(format!(
            "invalid did:web host: {host}"
        )));
    }
    let path: Vec<String> = parts.map(percent_decode).collect();
    if path.iter().any(|segment| {
        segment.is_empty()
            || segment.chars().any(|character| {
                matches!(character, '/' | '\\' | '?' | '#') || character.is_whitespace()
            })
    }) {
        return Err(DidSdkError::InvalidArgument(
            "invalid did:web path segment".into(),
        ));
    }
    let url = if path.is_empty() {
        format!("https://{host}/.well-known/did.json")
    } else {
        format!("https://{host}/{}/did.json", path.join("/"))
    };
    let parsed = reqwest::Url::parse(&url)
        .map_err(|error| DidSdkError::InvalidArgument(format!("invalid did:web URL: {error}")))?;
    if parsed.scheme() != "https"
        || parsed.host_str().is_none()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return Err(DidSdkError::InvalidArgument(
            "did:web URL must be an https URL without userinfo".into(),
        ));
    }
    if parsed.host_str().is_some_and(is_private_did_web_host) {
        return Err(DidSdkError::InvalidArgument(
            "did:web host must not be localhost or a private/link-local address".into(),
        ));
    }
    Ok(url)
}

fn is_private_did_web_host(host: &str) -> bool {
    let normalized = host.to_ascii_lowercase();
    if normalized == "localhost" || normalized.ends_with(".localhost") {
        return true;
    }
    let literal = normalized
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(normalized.as_str());
    match literal.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(ip)) => {
            ip.is_loopback()
                || ip.is_private()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
        }
        Ok(std::net::IpAddr::V6(ip)) => {
            let first = ip.segments()[0];
            ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
        Err(_) => false,
    }
}

fn convert_document(document: did_sdk::DidDocument) -> DidDocument {
    DidDocument {
        id: document.id,
        verification_methods: document
            .verification_method
            .into_iter()
            .map(|method| VerificationMethod {
                id: method.id,
                controller: method.controller,
                public_key_bytes: method
                    .public_key_multibase
                    .as_deref()
                    .and_then(|encoded| did_sdk::did::decode_multibase_key(encoded).ok())
                    .map(|key| key.to_vec())
                    .unwrap_or_default(),
            })
            .collect(),
    }
}
