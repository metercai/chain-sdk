//! `Centralized` 后端：HTTP 只读 + TTL 缓存（P5）；写请求签名在 P6。
//!
//! 端点契约见 `docs/ChainSdk-Interface-Contract.md` §5.2。只对 `get_anchor` 启用 TTL
//! 缓存；`cache_ttl_secs = 0` 关闭缓存。

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use async_lock::RwLock;
use async_trait::async_trait;
use futures::{SinkExt, StreamExt};
use reqwest::{Client, StatusCode, Url};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::events::SubscriptionTable;
use crate::role_gate::RoleGate;
use crate::{
    AnchorCreateOptions, AnchorRecord, AnchorSummary, AnchorType, AssertionPurpose, AttestedAnchor,
    AttestedHostIdentityStatus, AttestedParticipant, AttestedPersonProvider,
    AttestedPersonProviderList, AttestedService, ChainSdk, ChainSdkError, DidDocument, DidRecord,
    Ed25519PublicKey, Ed25519Signature, EventData, HealthStatus, HostBindingClaims,
    HostExecutionProof, HostIdentityAnchor, HostIdentityAnchorRegistration, HostRef,
    ParticipantRecord, PersonProviderRecord, PrincipalHostBinding, SdkCore, SdkRole, Unsubscribe,
};

const MAX_ANCHOR_CACHE_ENTRIES: usize = 1024;
const MAX_READ_BODY_BYTES: usize = 16 * 1024 * 1024;
const CREATE_ANCHOR_MAX_ATTEMPTS: usize = 3;

#[derive(Debug, Clone)]
struct CacheEntry {
    value: AnchorRecord,
    inserted: Instant,
}

#[derive(Debug, Deserialize)]
struct HealthPayload {
    healthy: bool,
    #[serde(default)]
    block_number: Option<u64>,
    #[serde(default)]
    detail: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ServiceHostBindingOfferResponse {
    claims: HostBindingClaims,
}

/// 中心化模拟链后端（HTTP）。
pub struct CentralizedChainSdk {
    core: SdkCore,
    http: Client,
    endpoint: String,
    ttl_secs: u64,
    anchors: RwLock<HashMap<String, CacheEntry>>,
    subscribers: Arc<SubscriptionTable>,
    ws_started: AtomicBool,
}

impl CentralizedChainSdk {
    pub(crate) fn new(core: SdkCore) -> Result<Self, ChainSdkError> {
        if core.config.mode != crate::config::ChainSdkMode::Centralized {
            return Err(ChainSdkError::ConfigError(
                "CentralizedChainSdk requires mode = centralized".into(),
            ));
        }
        crate::config::validate_centralized_endpoint(&core.config.centralized_endpoint)?;
        let http = Client::builder()
            .timeout(Duration::from_secs(10))
            .user_agent(concat!("chain-sdk/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| ChainSdkError::ConfigError(format!("build HTTP client: {error}")))?;
        Ok(Self {
            endpoint: core.config.centralized_endpoint.clone(),
            ttl_secs: core.config.cache_ttl_secs,
            core,
            http,
            anchors: RwLock::new(HashMap::new()),
            subscribers: Arc::new(SubscriptionTable::new()),
            ws_started: AtomicBool::new(false),
        })
    }

    fn url(&self, segments: &[&str]) -> Result<Url, ChainSdkError> {
        let mut url = Url::parse(&self.endpoint).map_err(|error| {
            ChainSdkError::ConfigError(format!("invalid centralized_endpoint: {error}"))
        })?;
        {
            let mut path = url.path_segments_mut().map_err(|()| {
                ChainSdkError::ConfigError(
                    "centralized_endpoint cannot be used as a base URL".into(),
                )
            })?;
            path.pop_if_empty();
            for segment in segments {
                path.push(segment);
            }
        }
        Ok(url)
    }

    fn validate_attestation_nonce(nonce: &str) -> Result<(), ChainSdkError> {
        if nonce.trim().is_empty() || nonce.len() > 256 {
            return Err(ChainSdkError::InvalidArgument(
                "attestation nonce must be 1..=256 characters".into(),
            ));
        }
        Ok(())
    }

    fn fresh_attestation_nonce() -> Result<String, ChainSdkError> {
        crate::attestation::fresh_attestation_nonce()
    }

    async fn send(&self, url: Url, op: &str) -> Result<reqwest::Response, ChainSdkError> {
        self.http
            .get(url)
            .send()
            .await
            .map_err(|error| ChainSdkError::NetworkError(format!("{op}: {error}")))
    }

    async fn fetch_optional<T: DeserializeOwned>(
        &self,
        url: Url,
        op: &str,
    ) -> Result<Option<T>, ChainSdkError> {
        let response = self.send(url, op).await?;
        if response.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        if !response.status().is_success() {
            return Err(status_error(response.status(), op));
        }
        read_json_limited(response, op).await.map(Some)
    }

    async fn fetch_required<T: DeserializeOwned>(
        &self,
        url: Url,
        op: &str,
    ) -> Result<T, ChainSdkError> {
        let response = self.send(url, op).await?;
        if !response.status().is_success() {
            return Err(status_error(response.status(), op));
        }
        read_json_limited(response, op).await
    }

    async fn fetch_required_mapped<T: DeserializeOwned>(
        &self,
        url: Url,
        op: &str,
    ) -> Result<T, ChainSdkError> {
        let response = self.send(url, op).await?;
        if !response.status().is_success() {
            return Err(map_server_error(response, op, ErrorContext::default()).await);
        }
        read_json_limited(response, op).await
    }

    fn cache_fresh(&self, entry: &CacheEntry) -> bool {
        entry.inserted.elapsed() < Duration::from_secs(self.ttl_secs)
    }

    async fn invalidate_anchor(&self, anchor_id: &str) {
        self.anchors.write().await.remove(anchor_id);
    }

    /// 发送 v2 签名写请求（调用方必须先完成角色门禁）。
    ///
    /// 待签名字节绑定 method/path+query/op/timestamp/nonce/canonical body；
    /// 签名头见附录 C.2。
    async fn signed_post<T: Serialize>(
        &self,
        op: &str,
        segments: &[&str],
        body: &T,
    ) -> Result<reqwest::Response, ChainSdkError> {
        let vault =
            self.core.vault.as_ref().ok_or_else(|| {
                ChainSdkError::SignerUnavailable("issuer requires KeyVault".into())
            })?;
        let keys = self
            .core
            .keys
            .as_ref()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("keys not loaded".into()))?;

        let url = self.url(segments)?;
        let path_and_query = match url.query() {
            Some(query) => format!("{}?{query}", url.path()),
            None => url.path().to_owned(),
        };
        let canonical = crate::canonical::canonical_json(body)?;
        let timestamp = crate::request_auth::current_request_timestamp();
        let nonce = crate::request_auth::generate_request_nonce()?;
        let payload = crate::request_auth::request_signing_input(
            "POST",
            &path_and_query,
            op,
            timestamp,
            &nonce,
            &canonical,
        );

        // S14：经唯一入口签名，强制 chain-account/ namespace。
        let signature =
            crate::keys::sign_extrinsic(vault.as_ref(), &keys.chain_account, &payload).await?;

        self.http
            .post(url)
            .header(
                crate::request_auth::HEADER_VERSION,
                crate::request_auth::REQUEST_AUTH_VERSION,
            )
            .header(crate::request_auth::HEADER_TIMESTAMP, timestamp.to_string())
            .header(crate::request_auth::HEADER_NONCE, nonce)
            .header("x-chain-signer", &keys.chain_account.0)
            .header("x-chain-signature", hex::encode(&signature.0))
            .header("x-chain-op", op)
            .json(body)
            .send()
            .await
            .map_err(|error| ChainSdkError::NetworkError(format!("{op}: {error}")))
    }
}

#[derive(Serialize)]
struct CreateAnchorBody<'a> {
    anchor_type: &'a AnchorType,
    payload_hash: &'a str,
    valid_until: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<&'a crate::AnchorSubject>,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_payload: Option<&'a serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    service_id: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    idempotency_key: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer_host: Option<&'a HostRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    issuer_host_proof: Option<&'a HostExecutionProof>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject_host: Option<&'a str>,
}

#[derive(Deserialize)]
struct CreateAnchorResponse {
    anchor_id: String,
}

const MAX_ERROR_BODY: usize = 16 * 1024;

#[derive(Debug, Deserialize)]
struct ServerErrorBody {
    code: String,
    #[serde(default)]
    message: String,
    #[serde(default)]
    #[allow(dead_code)]
    request_id: Option<String>,
    #[serde(default)]
    details: Option<serde_json::Value>,
}

#[derive(Debug)]
struct ServerError {
    code: String,
    message: String,
    details: Option<serde_json::Value>,
}

/// Context used to fill identifiers that are not present in the server body.
#[derive(Debug, Default, Clone, Copy)]
struct ErrorContext<'a> {
    anchor_id: Option<&'a str>,
    participant_id: Option<u32>,
}

async fn parse_server_error(mut response: reqwest::Response) -> Option<ServerError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_ERROR_BODY as u64)
    {
        return None;
    }
    let mut body = Vec::new();
    while let Ok(Some(chunk)) = response.chunk().await {
        let remaining = MAX_ERROR_BODY.saturating_sub(body.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        body.extend_from_slice(&chunk[..take]);
        if body.len() >= MAX_ERROR_BODY {
            break;
        }
    }
    let parsed: ServerErrorBody = serde_json::from_slice(&body).ok()?;
    if parsed.code.trim().is_empty() {
        return None;
    }
    Some(ServerError {
        code: parsed.code,
        message: parsed.message,
        details: parsed.details,
    })
}

fn map_server_code(error: &ServerError, context: ErrorContext<'_>) -> Option<ChainSdkError> {
    let message = if error.message.is_empty() {
        error.code.clone()
    } else {
        error.message.clone()
    };
    match error.code.as_str() {
        "ANCHOR_NOT_FOUND" => Some(ChainSdkError::AnchorNotFound(
            context.anchor_id.unwrap_or(message.as_str()).to_string(),
        )),
        "ANCHOR_PERMANENT" => Some(ChainSdkError::AnchorPermanent(
            context.anchor_id.unwrap_or(message.as_str()).to_string(),
        )),
        "ANCHOR_REVOKED" => Some(ChainSdkError::AnchorRevoked(
            context.anchor_id.unwrap_or(message.as_str()).to_string(),
        )),
        "ANCHOR_TYPE_NOT_REGISTERED" => {
            let anchor_type = error
                .details
                .as_ref()
                .and_then(|details| details.get("anchor_type"))
                .and_then(|value| serde_json::from_value::<AnchorType>(value.clone()).ok());
            Some(match anchor_type {
                Some(anchor_type) => ChainSdkError::AnchorTypeNotRegistered(anchor_type),
                None => ChainSdkError::InvalidArgument(message),
            })
        }
        "PARTICIPANT_NOT_FOUND" => Some(match context.participant_id {
            Some(id) => ChainSdkError::ParticipantNotFound(id),
            None => ChainSdkError::InvalidArgument(message),
        }),
        "PARTICIPANT_INACTIVE" => Some(match context.participant_id {
            Some(id) => ChainSdkError::ParticipantInactive(id),
            None => ChainSdkError::InvalidArgument(message),
        }),
        "UNAUTHORIZED"
        | "NOT_CHAIN_OWNER"
        | "INVALID_SIGNATURE"
        | "INVALID_DID_SIGNATURE"
        | "INVALID_OPERATOR_SIGNATURE"
        | "INVALID_DELEGATION_SIGNATURE"
        | "ISSUER_NOT_AUTHORIZED"
        | "DOMAIN_NOT_AUTHORIZED" => Some(ChainSdkError::Unauthorized(message)),
        "PARTICIPANT_ALREADY_EXISTS"
        | "DID_ALREADY_BOUND"
        | "OPERATOR_ALREADY_BOUND"
        | "CONFLICT"
        | "INVALID_ARGUMENT"
        | "ANCHOR_TYPE_UNSUPPORTED"
        | "IDEMPOTENCY_KEY_CONFLICT"
        | "INVALID_IDEMPOTENCY_KEY" => Some(ChainSdkError::InvalidArgument(message)),
        "HOST_IDENTITY_NOT_FOUND" => Some(ChainSdkError::HostIdentityNotFound(message)),
        "INVALID_HOST_IDENTITY_ANCHOR" | "HOST_IDENTITY_KEY_NOT_ACTIVE" => {
            Some(ChainSdkError::HostIdentityInvalid(message))
        }
        "HOST_IDENTITY_CONFLICT"
        | "HOST_IDENTITY_POINTER_CHANGED"
        | "HOST_IDENTITY_AUTHORITY_CHANGED" => Some(ChainSdkError::HostIdentityConflict(message)),
        "HOST_IDENTITY_AUTHORITY_NOT_ACTIVE" => {
            Some(ChainSdkError::HostIdentityAuthorityRejected(message))
        }
        "HOST_BINDING_NOT_FOUND" => Some(ChainSdkError::HostIdentityNotFound(message)),
        "INVALID_HOST_BINDING" | "HOST_BINDING_OFFER_STALE" => {
            Some(ChainSdkError::HostIdentityInvalid(message))
        }
        "HOST_BINDING_REVOKED" | "HOST_BINDING_HASH_CONFLICT" => {
            Some(ChainSdkError::HostIdentityConflict(message))
        }
        "SERVICE_NOT_FOUND" => Some(ChainSdkError::ServiceIdentityNotFound(message)),
        "SERVICE_NOT_ACTIVE" => Some(ChainSdkError::InvalidArgument(message)),
        "PERSON_PROVIDER_NOT_FOUND" => Some(ChainSdkError::PersonProviderNotFound(message)),
        "HOST_BINDING_AUTHORITY_DISABLED"
        | "SERVICE_HOST_BINDING_AUTHORITY_DISABLED"
        | "HOST_AUTHORITY_UNAVAILABLE" => Some(ChainSdkError::ChainUnavailable(message)),
        "INTERNAL" | "UNAVAILABLE" => Some(ChainSdkError::ChainUnavailable(message)),
        _ => None,
    }
}

async fn map_server_error(
    response: reqwest::Response,
    op: &str,
    context: ErrorContext<'_>,
) -> ChainSdkError {
    let status = response.status();
    if let Some(error) = parse_server_error(response).await {
        if let Some(mapped) = map_server_code(&error, context) {
            return mapped;
        }
    }
    status_error(status, op)
}

async fn parse_json<T: DeserializeOwned>(
    response: reqwest::Response,
    op: &str,
    context: ErrorContext<'_>,
) -> Result<T, ChainSdkError> {
    if !response.status().is_success() {
        return Err(map_server_error(response, op, context).await);
    }
    read_json_limited(response, op).await
}

async fn ensure_success(
    response: reqwest::Response,
    op: &str,
    context: ErrorContext<'_>,
) -> Result<(), ChainSdkError> {
    if response.status().is_success() {
        Ok(())
    } else {
        Err(map_server_error(response, op, context).await)
    }
}

async fn read_json_limited<T: DeserializeOwned>(
    mut response: reqwest::Response,
    op: &str,
) -> Result<T, ChainSdkError> {
    if response
        .content_length()
        .is_some_and(|length| length > MAX_READ_BODY_BYTES as u64)
    {
        return Err(ChainSdkError::NetworkError(format!(
            "{op}: response body exceeds {MAX_READ_BODY_BYTES} bytes"
        )));
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|error| ChainSdkError::NetworkError(format!("{op}: read body: {error}")))?
    {
        if body.len().saturating_add(chunk.len()) > MAX_READ_BODY_BYTES {
            return Err(ChainSdkError::NetworkError(format!(
                "{op}: response body exceeds {MAX_READ_BODY_BYTES} bytes"
            )));
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body)
        .map_err(|error| ChainSdkError::NetworkError(format!("{op}: invalid JSON: {error}")))
}

fn create_anchor_is_retryable(error: &ChainSdkError) -> bool {
    matches!(
        error,
        ChainSdkError::NetworkError(_) | ChainSdkError::ChainUnavailable(_)
    )
}

fn status_error(status: StatusCode, op: &str) -> ChainSdkError {
    match status.as_u16() {
        401 | 403 => ChainSdkError::Unauthorized(format!("{op}: HTTP {status}")),
        409 => ChainSdkError::InvalidArgument(format!("{op}: conflict (HTTP {status})")),
        _ if status.is_server_error() => {
            ChainSdkError::ChainUnavailable(format!("{op}: HTTP {status}"))
        }
        _ => ChainSdkError::NetworkError(format!("{op}: HTTP {status}")),
    }
}

impl CentralizedChainSdk {
    pub(crate) fn core(&self) -> &SdkCore {
        &self.core
    }
}

impl RoleGate for CentralizedChainSdk {
    fn role(&self) -> SdkRole {
        self.core.role
    }

    fn issuer_signing_enabled(&self) -> bool {
        self.core.config.capabilities.issuer_signing
    }

    fn self_participant_id(&self) -> u32 {
        self.core.config.participant_id
    }
}

#[async_trait]
impl ChainSdk for CentralizedChainSdk {
    fn participant_did(&self) -> &str {
        self.core.participant_did()
    }

    fn capabilities(&self) -> crate::config::Capabilities {
        self.core.config.capabilities
    }

    fn set_request_handler(&self, handler: Arc<dyn did_sdk::RequestHandler>) {
        self.core.set_request_handler(handler);
    }

    async fn preflight(&self) -> Result<(), ChainSdkError> {
        self.core.preflight_keys().await
    }

    async fn health_check(&self) -> Result<HealthStatus, ChainSdkError> {
        let url = self.url(&["health"])?;
        match self
            .fetch_required::<HealthPayload>(url, "health_check")
            .await
        {
            Ok(payload) => Ok(HealthStatus {
                healthy: payload.healthy,
                mode: "centralized".into(),
                detail: payload.detail,
                block_number: payload.block_number,
            }),
            Err(error) => Ok(HealthStatus {
                healthy: false,
                mode: "centralized".into(),
                detail: Some(error.to_string()),
                block_number: None,
            }),
        }
    }

    async fn get_anchor(&self, anchor_id: &str) -> Result<AnchorRecord, ChainSdkError> {
        if self.ttl_secs > 0 {
            let cache = self.anchors.read().await;
            if let Some(entry) = cache.get(anchor_id) {
                if self.cache_fresh(entry) {
                    return Ok(entry.value.clone());
                }
            }
        }

        let url = self.url(&["anchors", anchor_id])?;
        let anchor = self
            .fetch_optional::<AnchorRecord>(url, "get_anchor")
            .await?
            .ok_or_else(|| ChainSdkError::AnchorNotFound(anchor_id.to_string()))?;

        if self.ttl_secs > 0 {
            let mut cache = self.anchors.write().await;
            if !cache.contains_key(anchor_id) && cache.len() >= MAX_ANCHOR_CACHE_ENTRIES {
                let ttl = Duration::from_secs(self.ttl_secs);
                cache.retain(|_, entry| entry.inserted.elapsed() < ttl);
                if cache.len() >= MAX_ANCHOR_CACHE_ENTRIES {
                    if let Some(oldest) = cache
                        .iter()
                        .min_by_key(|(_, entry)| entry.inserted)
                        .map(|(key, _)| key.clone())
                    {
                        cache.remove(&oldest);
                    }
                }
            }
            cache.insert(
                anchor_id.to_string(),
                CacheEntry {
                    value: anchor.clone(),
                    inserted: Instant::now(),
                },
            );
        }
        Ok(anchor)
    }

    async fn get_anchor_fresh(&self, anchor_id: &str) -> Result<AnchorRecord, ChainSdkError> {
        let url = self.url(&["anchors", anchor_id])?;
        let anchor = self
            .fetch_optional::<AnchorRecord>(url, "get_anchor")
            .await?
            .ok_or_else(|| ChainSdkError::AnchorNotFound(anchor_id.to_string()))?;
        Ok(anchor)
    }

    async fn get_anchor_for_verification(
        &self,
        anchor_id: &str,
    ) -> Result<AnchorRecord, ChainSdkError> {
        let nonce = Self::fresh_attestation_nonce()?;
        let attested = self.get_anchor_attested(anchor_id, &nonce).await?;
        serde_json::from_str(&attested.anchor_json)
            .map_err(|error| ChainSdkError::AttestationInvalid(format!("anchor_json: {error}")))
    }

    async fn list_anchors(
        &self,
        anchor_type: Option<AnchorType>,
        submitter_id: Option<u32>,
    ) -> Result<Vec<AnchorRecord>, ChainSdkError> {
        let mut url = self.url(&["anchors"])?;
        {
            let mut query = url.query_pairs_mut();
            if let Some(anchor_type) = anchor_type.as_ref() {
                query.append_pair("anchor_type", anchor_type.as_str());
            }
            if let Some(submitter_id) = submitter_id {
                query.append_pair("submitter_id", &submitter_id.to_string());
            }
        }
        self.fetch_required::<Vec<AnchorRecord>>(url, "list_anchors")
            .await
    }

    async fn list_anchors_by_subject(
        &self,
        subject: &str,
        anchor_type: Option<AnchorType>,
    ) -> Result<Vec<AnchorSummary>, ChainSdkError> {
        let subject = subject.trim();
        if subject.is_empty() {
            return Err(ChainSdkError::InvalidArgument(
                "subject is required for anchor listing".into(),
            ));
        }
        let mut url = self.url(&["anchors"])?;
        {
            let mut query = url.query_pairs_mut();
            query.append_pair("subject", subject);
            if let Some(anchor_type) = anchor_type.as_ref() {
                query.append_pair("anchor_type", anchor_type.as_str());
            }
        }
        let listed = self
            .fetch_required::<Vec<AnchorSummary>>(url, "list_anchors_by_subject")
            .await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        Ok(listed
            .into_iter()
            .filter(|entry| !entry.revoked && (entry.valid_until == 0 || entry.valid_until > now))
            .filter(|entry| {
                anchor_type
                    .as_ref()
                    .is_none_or(|expected| &entry.anchor_type == expected)
            })
            .filter(|entry| {
                entry.subject.as_ref().is_some_and(|value| match value {
                    crate::types::AnchorSubject::Email(email)
                    | crate::types::AnchorSubject::Domain(email)
                    | crate::types::AnchorSubject::Host(email) => {
                        email.eq_ignore_ascii_case(subject)
                    }
                })
            })
            .collect())
    }

    async fn get_participant(
        &self,
        participant_id: u32,
    ) -> Result<ParticipantRecord, ChainSdkError> {
        let url = self.url(&["participants", &participant_id.to_string()])?;
        self.fetch_optional::<ParticipantRecord>(url, "get_participant")
            .await?
            .ok_or(ChainSdkError::ParticipantNotFound(participant_id))
    }

    async fn get_participant_by_did(
        &self,
        did: &str,
    ) -> Result<Option<ParticipantRecord>, ChainSdkError> {
        let url = self.url(&["participants", "by-did", did])?;
        self.fetch_optional::<ParticipantRecord>(url, "get_participant_by_did")
            .await
    }

    async fn get_participant_attested(
        &self,
        participant_id: u32,
        nonce: &str,
    ) -> Result<AttestedParticipant, ChainSdkError> {
        Self::validate_attestation_nonce(nonce)?;
        let mut url = self.url(&["participants", &participant_id.to_string(), "attested"])?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        let attested = self
            .fetch_optional::<AttestedParticipant>(url, "get_participant_attested")
            .await?
            .ok_or(ChainSdkError::ParticipantNotFound(participant_id))?;
        Ok(attested)
    }

    async fn get_participant_by_did_attested(
        &self,
        did: &str,
        nonce: &str,
    ) -> Result<Option<AttestedParticipant>, ChainSdkError> {
        Self::validate_attestation_nonce(nonce)?;
        if did.trim().is_empty() {
            return Err(ChainSdkError::InvalidArgument(
                "participant DID must not be empty".into(),
            ));
        }
        let mut url = self.url(&["participants", "by-did", did, "attested"])?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        let attested = self
            .fetch_optional::<AttestedParticipant>(url, "get_participant_by_did_attested")
            .await?;
        Ok(attested)
    }

    async fn get_participant_for_verification(
        &self,
        participant_id: u32,
    ) -> Result<ParticipantRecord, ChainSdkError> {
        let nonce = Self::fresh_attestation_nonce()?;
        let attested = self
            .get_participant_attested(participant_id, &nonce)
            .await?;
        serde_json::from_str(&attested.participant_json).map_err(|error| {
            ChainSdkError::AttestationInvalid(format!("participant_json: {error}"))
        })
    }

    async fn get_participant_by_did_for_verification(
        &self,
        did: &str,
    ) -> Result<Option<ParticipantRecord>, ChainSdkError> {
        let nonce = Self::fresh_attestation_nonce()?;
        let Some(attested) = self.get_participant_by_did_attested(did, &nonce).await? else {
            return Ok(None);
        };
        serde_json::from_str(&attested.participant_json)
            .map(Some)
            .map_err(|error| {
                ChainSdkError::AttestationInvalid(format!("participant_json: {error}"))
            })
    }

    async fn list_participants(&self) -> Result<Vec<ParticipantRecord>, ChainSdkError> {
        let url = self.url(&["participants"])?;
        self.fetch_required::<Vec<ParticipantRecord>>(url, "list_participants")
            .await
    }

    async fn person_providers(&self) -> Result<Vec<PersonProviderRecord>, ChainSdkError> {
        let url = self.url(&["person-providers"])?;
        let providers = self
            .fetch_required::<Vec<PersonProviderRecord>>(url, "list_person_providers")
            .await?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        Ok(providers
            .into_iter()
            .filter(|record| record.is_active_at(now))
            .collect())
    }

    async fn person_provider(
        &self,
        provider_id: &str,
    ) -> Result<PersonProviderRecord, ChainSdkError> {
        crate::validate_person_provider_id(provider_id)?;
        let url = self.url(&["person-providers", provider_id])?;
        self.fetch_optional::<PersonProviderRecord>(url, "get_person_provider")
            .await?
            .ok_or_else(|| ChainSdkError::PersonProviderNotFound(provider_id.to_string()))
    }

    async fn default_person_provider(&self) -> Result<Option<PersonProviderRecord>, ChainSdkError> {
        let url = self.url(&["person-providers", "default"])?;
        self.fetch_optional::<PersonProviderRecord>(url, "get_default_person_provider")
            .await
    }

    async fn person_providers_attested(
        &self,
        nonce: &str,
    ) -> Result<AttestedPersonProviderList, ChainSdkError> {
        Self::validate_attestation_nonce(nonce)?;
        let mut url = self.url(&["person-providers", "attested"])?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        self.fetch_required::<AttestedPersonProviderList>(url, "person_providers_attested")
            .await
    }

    async fn person_provider_attested(
        &self,
        provider_id: &str,
        nonce: &str,
    ) -> Result<AttestedPersonProvider, ChainSdkError> {
        Self::validate_attestation_nonce(nonce)?;
        crate::validate_person_provider_id(provider_id)?;
        let mut url = self.url(&["person-providers", provider_id, "attested"])?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        self.fetch_optional::<AttestedPersonProvider>(url, "person_provider_attested")
            .await?
            .ok_or_else(|| ChainSdkError::PersonProviderNotFound(provider_id.to_string()))
    }

    async fn default_person_provider_attested(
        &self,
        nonce: &str,
    ) -> Result<Option<AttestedPersonProvider>, ChainSdkError> {
        Self::validate_attestation_nonce(nonce)?;
        let mut url = self.url(&["person-providers", "default", "attested"])?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        self.fetch_optional::<AttestedPersonProvider>(url, "default_person_provider_attested")
            .await
    }

    async fn resolve_did(&self, did: &str) -> Result<Option<DidRecord>, ChainSdkError> {
        self.core.require_did_resolution()?;
        let url = self.url(&["dids", did])?;
        self.fetch_optional::<DidRecord>(url, "resolve_did").await
    }

    fn resolve_did_key(&self, did: &str) -> Result<Ed25519PublicKey, ChainSdkError> {
        self.core.require_did_resolution()?;
        let port = self
            .core
            .did
            .as_ref()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("did-sdk not assembled".into()))?;
        port.resolve_did_key(did)
    }

    async fn resolve_did_web(&self, did: &str) -> Result<DidDocument, ChainSdkError> {
        self.core.require_did_resolution()?;
        let port = self
            .core
            .did
            .as_ref()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("did-sdk not assembled".into()))?;
        port.resolve_did_web(did).await
    }

    async fn get_anchor_attested_evidence(
        &self,
        anchor_id: &str,
        nonce: &str,
    ) -> Result<AttestedAnchor, ChainSdkError> {
        Self::validate_attestation_nonce(nonce)?;
        let mut url = self.url(&["anchors", anchor_id, "attested"])?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        let attested = self
            .fetch_optional::<AttestedAnchor>(url, "get_anchor_attested_evidence")
            .await?
            .ok_or_else(|| ChainSdkError::AnchorNotFound(anchor_id.to_string()))?;
        Ok(attested)
    }

    async fn get_anchor_attested(
        &self,
        anchor_id: &str,
        nonce: &str,
    ) -> Result<AttestedAnchor, ChainSdkError> {
        // Raw chain-owner evidence. Chain-sdk no longer owns a scalar trust root: the caller
        // must verify it with did-sdk AnchorVerifier against the Host's trust-roots document.
        self.get_anchor_attested_evidence(anchor_id, nonce).await
    }

    async fn get_host_identity_status(
        &self,
        host_id: &str,
        nonce: &str,
    ) -> Result<AttestedHostIdentityStatus, ChainSdkError> {
        Self::validate_attestation_nonce(nonce)?;
        let mut url = self.url(&["hosts", host_id, "identity-status"])?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        self.fetch_required_mapped(url, "get_host_identity_status")
            .await
    }

    async fn create_anchor(
        &self,
        anchor_type: AnchorType,
        payload_hash: &str,
        valid_until: u64,
    ) -> Result<String, ChainSdkError> {
        self.create_anchor_with_options(
            anchor_type,
            payload_hash,
            valid_until,
            AnchorCreateOptions::default(),
        )
        .await
    }

    async fn create_anchor_with_options(
        &self,
        anchor_type: AnchorType,
        payload_hash: &str,
        valid_until: u64,
        options: AnchorCreateOptions,
    ) -> Result<String, ChainSdkError> {
        self.ensure_issuer()?;
        let body = CreateAnchorBody {
            anchor_type: &anchor_type,
            payload_hash,
            valid_until,
            subject: options.subject.as_ref(),
            public_payload: options.public_payload.as_ref(),
            service_id: options.service_id.as_deref(),
            idempotency_key: options.idempotency_key.as_deref(),
            profile: options.profile.as_deref(),
            issuer_host: options.issuer_host.as_ref(),
            issuer_host_proof: options.issuer_host_proof.as_ref(),
            subject_host: options.subject_host.as_deref(),
        };
        let idempotent = options.idempotency_key.is_some();
        let mut attempt = 0usize;
        loop {
            attempt += 1;
            let result = match self.signed_post("create_anchor", &["anchors"], &body).await {
                Ok(response) => {
                    parse_json::<CreateAnchorResponse>(
                        response,
                        "create_anchor",
                        ErrorContext::default(),
                    )
                    .await
                }
                Err(error) => Err(error),
            };
            match result {
                Ok(created) => return Ok(created.anchor_id),
                Err(error)
                    if idempotent
                        && attempt < CREATE_ANCHOR_MAX_ATTEMPTS
                        && create_anchor_is_retryable(&error) =>
                {
                    tracing::warn!(
                        attempt,
                        %error,
                        "create_anchor failed ambiguously; retrying with idempotency key"
                    );
                    tokio::time::sleep(Duration::from_millis(100 * attempt as u64)).await;
                }
                Err(error) => return Err(error),
            }
        }
    }

    async fn register_host_identity_anchor(
        &self,
        anchor: &HostIdentityAnchor,
    ) -> Result<HostIdentityAnchorRegistration, ChainSdkError> {
        self.ensure_issuer()?;
        let response = self
            .signed_post(
                "register_host_identity_anchor",
                &["host-identity-anchors"],
                anchor,
            )
            .await?;
        parse_json::<HostIdentityAnchorRegistration>(
            response,
            "register_host_identity_anchor",
            ErrorContext::default(),
        )
        .await
    }

    async fn offer_service_host_binding(
        &self,
        service_id: &str,
        host_id: &str,
        initial_host_key_binding_hash: &str,
    ) -> Result<HostBindingClaims, ChainSdkError> {
        self.ensure_issuer()?;
        let body = serde_json::json!({
            "service_id": service_id,
            "host_id": host_id,
            "initial_host_key_binding_hash": initial_host_key_binding_hash,
        });
        let response = self
            .signed_post(
                "offer_service_host_binding",
                &["service-host-bindings", "offer"],
                &body,
            )
            .await?;
        let parsed: ServiceHostBindingOfferResponse = parse_json(
            response,
            "offer_service_host_binding",
            ErrorContext::default(),
        )
        .await?;
        Ok(parsed.claims)
    }

    async fn issue_service_host_binding(
        &self,
        claims: &HostBindingClaims,
        host_acceptance: &HostExecutionProof,
    ) -> Result<PrincipalHostBinding, ChainSdkError> {
        self.ensure_issuer()?;
        let body = serde_json::json!({
            "claims": claims,
            "host_acceptance": host_acceptance,
        });
        let response = self
            .signed_post(
                "issue_service_host_binding",
                &["service-host-bindings"],
                &body,
            )
            .await?;
        parse_json(
            response,
            "issue_service_host_binding",
            ErrorContext::default(),
        )
        .await
    }

    async fn revoke_anchor(&self, anchor_id: &str) -> Result<(), ChainSdkError> {
        self.ensure_issuer()?;
        let response = self
            .signed_post(
                "revoke_anchor",
                &["anchors", anchor_id, "revoke"],
                &serde_json::json!({}),
            )
            .await?;
        ensure_success(
            response,
            "revoke_anchor",
            ErrorContext {
                anchor_id: Some(anchor_id),
                ..Default::default()
            },
        )
        .await?;
        self.invalidate_anchor(anchor_id).await;
        Ok(())
    }

    async fn renew_anchor(
        &self,
        anchor_id: &str,
        new_valid_until: u64,
    ) -> Result<(), ChainSdkError> {
        self.ensure_issuer()?;
        let response = self
            .signed_post(
                "renew_anchor",
                &["anchors", anchor_id, "renew"],
                &serde_json::json!({ "valid_until": new_valid_until }),
            )
            .await?;
        ensure_success(
            response,
            "renew_anchor",
            ErrorContext {
                anchor_id: Some(anchor_id),
                ..Default::default()
            },
        )
        .await?;
        self.invalidate_anchor(anchor_id).await;
        Ok(())
    }

    async fn update_controller_did(
        &self,
        participant_id: u32,
        new_controller_did: &str,
        new_did_signature: &[u8],
    ) -> Result<(), ChainSdkError> {
        self.ensure_self(participant_id)?;
        let response = self
            .signed_post(
                "update_controller_did",
                &[
                    "participants",
                    &participant_id.to_string(),
                    "controller-did",
                ],
                &serde_json::json!({
                    "controller_did": new_controller_did,
                    "new_did_signature": hex::encode(new_did_signature),
                }),
            )
            .await?;
        ensure_success(
            response,
            "update_controller_did",
            ErrorContext {
                participant_id: Some(participant_id),
                ..Default::default()
            },
        )
        .await?;
        self.core.set_self_controller_did(new_controller_did);
        Ok(())
    }

    async fn sign_participant_assertion(
        &self,
        payload: &[u8],
        purpose: AssertionPurpose,
    ) -> Result<Ed25519Signature, ChainSdkError> {
        self.ensure_signer()?;
        self.core.sign_participant_assertion(payload, purpose).await
    }

    fn subscribe_event(
        &self,
        event_name: &str,
        callback: Box<dyn Fn(EventData) + Send + Sync>,
    ) -> Result<Unsubscribe, ChainSdkError> {
        let handle = self.subscribers.register(event_name, callback);
        if !self.ws_started.swap(true, Ordering::SeqCst) {
            start_event_stream(
                self.core.config.centralized_endpoint.clone(),
                Arc::clone(&self.subscribers),
            );
        }
        Ok(handle)
    }
}

fn websocket_url(endpoint: &str) -> String {
    let trimmed = endpoint.trim_end_matches('/');
    if let Some(rest) = trimmed.strip_prefix("https://") {
        format!("wss://{rest}/events")
    } else if let Some(rest) = trimmed.strip_prefix("http://") {
        format!("ws://{rest}/events")
    } else if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
        format!("{trimmed}/events")
    } else {
        format!("ws://{trimmed}/events")
    }
}

/// 单连接 + 重连的事件流（POC）。
///
/// `Unsubscribe` 只移除回调；连接保持到进程结束（或服务端关闭）。
async fn run_event_stream(endpoint: String, table: Arc<SubscriptionTable>) {
    loop {
        let url = websocket_url(&endpoint);
        match tokio_tungstenite::connect_async(&url).await {
            Ok((mut socket, _)) => {
                while let Some(message) = socket.next().await {
                    match message {
                        Ok(tokio_tungstenite::tungstenite::Message::Text(text)) => {
                            match serde_json::from_str::<EventData>(&text) {
                                Ok(event) => table.emit(&event),
                                Err(error) => {
                                    tracing::warn!(%error, "ignore malformed event frame");
                                }
                            }
                        }
                        Ok(tokio_tungstenite::tungstenite::Message::Ping(payload)) => {
                            let _ = socket
                                .send(tokio_tungstenite::tungstenite::Message::Pong(payload))
                                .await;
                        }
                        Ok(tokio_tungstenite::tungstenite::Message::Close(_)) | Err(_) => break,
                        _ => {}
                    }
                }
            }
            Err(error) => {
                tracing::warn!(%error, %url, "centralized event socket unavailable; retrying");
            }
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn start_event_stream(endpoint: String, table: Arc<SubscriptionTable>) {
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(run_event_stream(endpoint, table));
        return;
    }
    std::thread::spawn(move || {
        if let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
            runtime.block_on(run_event_stream(endpoint, table));
        }
    });
}

#[async_trait]
impl crate::service_identity::ServiceIdentityRegistry for CentralizedChainSdk {
    async fn service_identity(
        &self,
        service_id: &str,
    ) -> Result<crate::service_identity::ServiceIdentity, ChainSdkError> {
        let url = self.url(&["services", service_id])?;
        self.fetch_optional(url, "get_service_identity")
            .await?
            .ok_or_else(|| ChainSdkError::ServiceIdentityNotFound(service_id.to_string()))
    }

    async fn service_identity_attested(
        &self,
        service_id: &str,
        nonce: &str,
    ) -> Result<AttestedService, ChainSdkError> {
        Self::validate_attestation_nonce(nonce)?;
        if service_id.trim().is_empty() {
            return Err(ChainSdkError::InvalidArgument(
                "service_id must not be empty".into(),
            ));
        }
        let mut url = self.url(&["services", service_id, "attested"])?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        let attested = self
            .fetch_optional::<AttestedService>(url, "service_identity_attested")
            .await?
            .ok_or_else(|| ChainSdkError::ServiceIdentityNotFound(service_id.to_string()))?;
        Ok(attested)
    }

    async fn service_host_binding_attested(
        &self,
        service_id: &str,
        host_id: &str,
        nonce: &str,
    ) -> Result<Option<crate::AttestedServiceHostBinding>, ChainSdkError> {
        Self::validate_attestation_nonce(nonce)?;
        if service_id.trim().is_empty() || host_id.trim().is_empty() {
            return Err(ChainSdkError::InvalidArgument(
                "service_id and host_id must not be empty".into(),
            ));
        }
        let mut url = self.url(&["services", service_id, "host-bindings", host_id, "attested"])?;
        url.query_pairs_mut().append_pair("nonce", nonce);
        self.fetch_optional::<crate::AttestedServiceHostBinding>(
            url,
            "service_host_binding_attested",
        )
        .await
    }

    async fn service_identity_for_verification(
        &self,
        service_id: &str,
    ) -> Result<crate::service_identity::ServiceIdentity, ChainSdkError> {
        let nonce = Self::fresh_attestation_nonce()?;
        let attested = self.service_identity_attested(service_id, &nonce).await?;
        serde_json::from_str(&attested.service_json)
            .map_err(|error| ChainSdkError::AttestationInvalid(format!("service_json: {error}")))
    }

    async fn verify_delegation(
        &self,
        credential: &[u8],
        anchor_proof_roots: &did_sdk::AnchorProofRoots,
    ) -> Result<crate::service_identity::ServiceBindingVerification, ChainSdkError> {
        use crate::service_identity::{
            ServiceBindingVerification, ServiceIdentityState, ServiceRole,
            validate_service_role_scope, validate_verification_method,
        };

        let binding: crate::did_sdk::ServiceIdentityBinding = serde_json::from_slice(credential)
            .map_err(|error| {
                ChainSdkError::ServiceIdentityBindingInvalid(format!("credential: {error}"))
            })?;
        binding.verify_proofs().map_err(|error| {
            ChainSdkError::ServiceIdentityBindingInvalid(format!("credential: {error}"))
        })?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .unwrap_or(0);
        if !binding.is_active_at(now) {
            return Ok(ServiceBindingVerification {
                valid: false,
                reason: Some("credential is expired or not yet valid".into()),
            });
        }
        let claims = &binding.claims;
        let role = ServiceRole::parse(&claims.role).ok_or_else(|| {
            ChainSdkError::ServiceIdentityBindingInvalid(format!(
                "unsupported service role: {}",
                claims.role
            ))
        })?;
        validate_verification_method(&claims.service_id, &claims.verification_method)?;
        validate_service_role_scope(role, claims.scope.as_deref())?;
        if claims.authority_kind != "chain_account" {
            return Err(ChainSdkError::ServiceIdentityBindingInvalid(
                "authority_kind must be chain_account".into(),
            ));
        }
        let nonce = Self::fresh_attestation_nonce()?;
        let attested = self
            .service_identity_attested(&claims.service_id, &nonce)
            .await?;
        if !anchor_proof_roots.contains(&attested.proof.signer) {
            return Err(ChainSdkError::AttestationInvalid(
                "service identity attestation signer is not a trusted Host root".into(),
            ));
        }
        let identity = crate::verify_attested_service(
            &attested,
            &claims.service_id,
            &nonce,
            &attested.proof.signer,
        )?;
        if identity.state != ServiceIdentityState::Active {
            return Ok(ServiceBindingVerification {
                valid: false,
                reason: Some("service is not active".into()),
            });
        }
        let Some(matching) = identity.find_active_role_binding(
            &claims.verification_method,
            role,
            claims.scope.as_deref(),
            now,
        ) else {
            return Ok(ServiceBindingVerification {
                valid: false,
                reason: Some("binding is not registered".into()),
            });
        };
        let valid = matching.authority == claims.authority
            && matching.epoch == claims.epoch
            && matching.valid_from == claims.valid_from
            && matching.valid_until == claims.valid_until;
        Ok(ServiceBindingVerification {
            valid,
            reason: if valid {
                None
            } else {
                Some("binding authority/epoch/validity mismatch".into())
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn host_binding_authority_disabled_maps_to_chain_unavailable() {
        for code in [
            "HOST_BINDING_AUTHORITY_DISABLED",
            "SERVICE_HOST_BINDING_AUTHORITY_DISABLED",
        ] {
            let error = ServerError {
                code: code.to_string(),
                message: "HostBinding authority is disabled".into(),
                details: None,
            };
            let mapped = map_server_code(&error, ErrorContext::default());
            assert!(matches!(mapped, Some(ChainSdkError::ChainUnavailable(_))));
        }
    }

    #[test]
    fn unsupported_anchor_type_maps_to_invalid_argument() {
        let error = ServerError {
            code: "ANCHOR_TYPE_UNSUPPORTED".into(),
            message: "anchor type Warrant is retired".into(),
            details: None,
        };
        let mapped = map_server_code(&error, ErrorContext::default());
        assert!(matches!(mapped, Some(ChainSdkError::InvalidArgument(_))));
    }
}
