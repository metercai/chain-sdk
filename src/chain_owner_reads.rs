//! Strict, proof-preserving chain-owner signed reads for Person Provider records, ServiceIdentity,
//! Service HostBindings and anchors.
//!
//! [`ChainOwnerSignedReadClient`] is the production read path for the signed routes
//! `GET /person-providers/{provider_id}/attested?nonce=<64hex>`,
//! `GET /services/{service_id}/attested?nonce=<64hex>`,
//! `GET /services/{service_id}/host-bindings/{host_id}/attested?nonce=<64hex>` and
//! `GET /anchors/{anchor_id}/attested?nonce=<64hex>`. It has no legacy or unverified
//! constructor: every client uses [`ProfileHostTransportConfig`] through
//! [`ProfileHostTransportConfig::build_strict_reqwest_client`], so HTTPS requires explicitly
//! pinned TLS roots (no system/webpki roots), HTTP is allowed only on a literal loopback IP with
//! a non-empty authentication header, redirects are disabled, and the timeout and response body
//! are bounded. Successful proof responses must carry `Cache-Control: no-store` and a
//! `Content-Type` of `application/json`; the client sends `Cache-Control: no-store` on each
//! request and issues `GET` only.
//!
//! The client pins caller-supplied [`AnchorProofRoots`] separately from any
//! [`crate::profile_host::ProfileHostClient`] HostProof roots. It never accepts a signer, nonce
//! or proof trust root from a response. Provider reads verify the
//! `PersonProviderAttestation-v1` proof and return the exact proof and signed JSON together with
//! the decoded [`PersonProviderRecord`]. Service reads verify the `ServiceAttestation-v1` or
//! `ServiceHostBindingAttestation-v1` proof under the same pinned roots, binding the exact
//! ServiceID/HostID, nonce and freshness, and return the complete signed ServiceIdentity
//! (including every historical role binding) or HostBinding evidence unchanged. Anchor reads
//! verify the `AnchorProof-v1` proof and return the exact proof and signed JSON together with the
//! decoded [`AnchorRecord`]. Freshness is evaluated against the caller-supplied trusted `now` and
//! the 300-second chain-owner attestation window.
//!
//! Every non-redirect response, including errors and `404`s, must carry `Cache-Control: no-store`
//! and `Content-Type: application/json` before it is interpreted. A `404` must additionally carry
//! a valid chain-owner JSON error envelope; otherwise strict reads return
//! [`ChainSdkError::ChainUnavailable`]. A `404` is never treated as verified absence, and
//! Service HostBinding reads never return `Ok(None)`: they return `Err` for every `404`.
//!
//! This layer deliberately does not impose App policy: Provider/Service/HostBinding state and
//! validity filtering, role/scope authorization and authority-key, credential, receipt, revocation
//! and lifecycle checks remain the caller's job.
//! [`ChainOwnerSignedReadClient::anchor_attested_issued_vc_at`] is an optional clearly named
//! helper that additionally checks the typed `IssuedVc` claim and anchor lifecycle through
//! did-sdk's `AnchorVerifier` and `IssuedVcClaimVerifier`.

use std::time::{SystemTime, UNIX_EPOCH};

use did_sdk::{
    AnchorClaimContext, AnchorEvidence, AnchorProof, AnchorProofRoots, AnchorProofV1Verifier,
    AnchorProofVerifier, AnchorRecord, AnchorVerifier, AttestedAnchor, Expectation,
    IssuedVcClaimVerifier, VerifiableCredential,
};
use reqwest::Url;
use serde::{Deserialize, de::DeserializeOwned};

use crate::profile_host::{
    ProfileHostTransportConfig, ProfileHostTransportInfo, chain_owner_rejection,
    has_no_store_cache_control, read_bounded_body, validate_nonce,
};
use crate::{
    ATTESTATION_MAX_CLOCK_SKEW_SECS, AttestedPersonProvider, AttestedService,
    AttestedServiceHostBinding, ChainSdkError, PersonProviderRecord, ServiceHostBindingEvidence,
    ServiceIdentity, validate_service_id,
};

const MAX_ANCHOR_ID_BYTES: usize = 256;
const PERSON_PROVIDER_ATTESTED_CONTEXT: &str = "person provider attested";
const SERVICE_IDENTITY_ATTESTED_CONTEXT: &str = "service identity attested";
const SERVICE_HOST_BINDING_ATTESTED_CONTEXT: &str = "service host binding attested";
const ANCHOR_ATTESTED_CONTEXT: &str = "anchor attested";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictAnchorProof {
    version: u8,
    nonce: String,
    attested_at: u64,
    signer: String,
    signature: String,
}

impl From<StrictAnchorProof> for AnchorProof {
    fn from(proof: StrictAnchorProof) -> Self {
        Self {
            version: proof.version,
            nonce: proof.nonce,
            attested_at: proof.attested_at,
            signer: proof.signer,
            signature: proof.signature,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictAttestedPersonProvider {
    provider_json: String,
    proof: StrictAnchorProof,
}

impl From<StrictAttestedPersonProvider> for AttestedPersonProvider {
    fn from(attested: StrictAttestedPersonProvider) -> Self {
        Self {
            provider_json: attested.provider_json,
            proof: attested.proof.into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictAttestedService {
    service_json: String,
    proof: StrictAnchorProof,
}

impl From<StrictAttestedService> for AttestedService {
    fn from(attested: StrictAttestedService) -> Self {
        Self {
            service_json: attested.service_json,
            proof: attested.proof.into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictAttestedServiceHostBinding {
    binding_json: String,
    proof: StrictAnchorProof,
}

impl From<StrictAttestedServiceHostBinding> for AttestedServiceHostBinding {
    fn from(attested: StrictAttestedServiceHostBinding) -> Self {
        Self {
            binding_json: attested.binding_json,
            proof: attested.proof.into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictAttestedAnchor {
    anchor_json: String,
    proof: StrictAnchorProof,
}

impl From<StrictAttestedAnchor> for AttestedAnchor {
    fn from(attested: StrictAttestedAnchor) -> Self {
        Self {
            anchor_json: attested.anchor_json,
            proof: attested.proof.into(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictAnchorRecord {
    anchor_id: String,
    anchor_type: did_sdk::anchor::AnchorType,
    submitter_id: u32,
    issuer_did: String,
    delegated_by_did: Option<String>,
    payload_hash: String,
    revoked: bool,
    created_at: u64,
    valid_until: u64,
    #[serde(default)]
    subject: Option<did_sdk::anchor::AnchorSubject>,
    #[serde(default)]
    public_payload: Option<serde_json::Value>,
    #[serde(default)]
    service_id: Option<String>,
    #[serde(default)]
    profile: Option<String>,
    #[serde(default)]
    issuer_host: Option<did_sdk::host::HostRef>,
    #[serde(default)]
    issuer_host_proof: Option<did_sdk::host::HostExecutionProof>,
    #[serde(default)]
    subject_host: Option<String>,
}

impl From<StrictAnchorRecord> for AnchorRecord {
    fn from(record: StrictAnchorRecord) -> Self {
        Self {
            anchor_id: record.anchor_id,
            anchor_type: record.anchor_type,
            submitter_id: record.submitter_id,
            issuer_did: record.issuer_did,
            delegated_by_did: record.delegated_by_did,
            payload_hash: record.payload_hash,
            revoked: record.revoked,
            created_at: record.created_at,
            valid_until: record.valid_until,
            subject: record.subject,
            public_payload: record.public_payload,
            service_id: record.service_id,
            profile: record.profile,
            issuer_host: record.issuer_host,
            issuer_host_proof: record.issuer_host_proof,
            subject_host: record.subject_host,
        }
    }
}

/// Verified Person Provider attestation with its exact chain-owner proof and signed JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedPersonProviderAttestation {
    /// Exact `PersonProviderAttestation-v1` chain-owner proof envelope.
    pub proof: AnchorProof,
    /// Exact `provider_json` string covered by `proof`.
    pub provider_json: String,
    /// Decoded Provider record covered by `proof`.
    pub record: PersonProviderRecord,
}

impl VerifiedPersonProviderAttestation {
    /// Rebuild the exact `AttestedPersonProvider` wire envelope that was verified.
    #[must_use]
    pub fn attested(&self) -> AttestedPersonProvider {
        AttestedPersonProvider {
            provider_json: self.provider_json.clone(),
            proof: self.proof.clone(),
        }
    }

    /// Consume this result and return the exact `AttestedPersonProvider` envelope that was verified.
    #[must_use]
    pub fn into_attested(self) -> AttestedPersonProvider {
        AttestedPersonProvider {
            provider_json: self.provider_json,
            proof: self.proof,
        }
    }
}

/// Verified ServiceIdentity attestation with its exact chain-owner proof and signed JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedServiceIdentityAttestation {
    /// Exact `ServiceAttestation-v1` chain-owner proof envelope.
    pub proof: AnchorProof,
    /// Exact `service_json` string covered by `proof`.
    pub service_json: String,
    /// Complete decoded ServiceIdentity covered by `proof`, including all role-binding history.
    pub identity: ServiceIdentity,
}

impl VerifiedServiceIdentityAttestation {
    /// Rebuild the exact `AttestedService` wire envelope that was verified.
    #[must_use]
    pub fn attested(&self) -> AttestedService {
        AttestedService {
            service_json: self.service_json.clone(),
            proof: self.proof.clone(),
        }
    }

    /// Consume this result and return the exact `AttestedService` envelope that was verified.
    #[must_use]
    pub fn into_attested(self) -> AttestedService {
        AttestedService {
            service_json: self.service_json,
            proof: self.proof,
        }
    }
}

/// Verified ServiceHostBinding attestation with its exact chain-owner proof and signed JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedServiceHostBindingAttestation {
    /// Exact `ServiceHostBindingAttestation-v1` chain-owner proof envelope.
    pub proof: AnchorProof,
    /// Exact `binding_json` string covered by `proof`.
    pub binding_json: String,
    /// Decoded HostBinding evidence covered by `proof`.
    pub binding: ServiceHostBindingEvidence,
}

impl VerifiedServiceHostBindingAttestation {
    /// Rebuild the exact `AttestedServiceHostBinding` wire envelope that was verified.
    #[must_use]
    pub fn attested(&self) -> AttestedServiceHostBinding {
        AttestedServiceHostBinding {
            binding_json: self.binding_json.clone(),
            proof: self.proof.clone(),
        }
    }

    /// Consume this result and return the exact `AttestedServiceHostBinding` envelope that was verified.
    #[must_use]
    pub fn into_attested(self) -> AttestedServiceHostBinding {
        AttestedServiceHostBinding {
            binding_json: self.binding_json,
            proof: self.proof,
        }
    }
}

/// Verified anchor attestation with its exact chain-owner proof and signed JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAnchorAttestation {
    /// Exact `AnchorProof-v1` chain-owner proof envelope.
    pub proof: AnchorProof,
    /// Exact `anchor_json` string covered by `proof`.
    pub anchor_json: String,
    /// Decoded Anchor record covered by `proof`.
    pub anchor: AnchorRecord,
}

impl VerifiedAnchorAttestation {
    /// Rebuild the exact `AttestedAnchor` wire envelope that was verified.
    #[must_use]
    pub fn attested(&self) -> AttestedAnchor {
        AttestedAnchor {
            anchor_json: self.anchor_json.clone(),
            proof: self.proof.clone(),
        }
    }

    /// Consume this result and return the exact `AttestedAnchor` envelope that was verified.
    #[must_use]
    pub fn into_attested(self) -> AttestedAnchor {
        AttestedAnchor {
            anchor_json: self.anchor_json,
            proof: self.proof,
        }
    }
}

/// Strict chain-owner signed-read client for Provider attestations and anchors.
///
/// Construct it with [`Self::with_pinned_transport`]; there is deliberately no development or
/// unverified transport constructor. A response is returned only after the chain-owner proof,
/// signer/root pin, nonce, request binding and freshness all verify.
#[derive(Clone)]
pub struct ChainOwnerSignedReadClient {
    endpoint: String,
    anchor_proof_roots: AnchorProofRoots,
    http: reqwest::Client,
    transport: ProfileHostTransportInfo,
}

impl ChainOwnerSignedReadClient {
    /// Build a strict client from pinned transport configuration and pinned AnchorProof roots.
    ///
    /// `anchor_proof_roots` are the trusted chain-owner AnchorProof signer DIDs. The set must be
    /// non-empty and comes only from trusted configuration/distribution. `transport` applies the
    /// same pinned-TLS-or-authenticated-literal-loopback, no-redirect, bounded-timeout policy as
    /// [`ProfileHostTransportConfig`]. The endpoint must be an absolute http(s) base URL without
    /// credentials, query or fragment; a deployed path prefix is preserved when routes are joined.
    pub fn with_pinned_transport(
        endpoint: impl Into<String>,
        anchor_proof_roots: AnchorProofRoots,
        transport: ProfileHostTransportConfig,
    ) -> Result<Self, ChainSdkError> {
        if anchor_proof_roots.is_empty() {
            return Err(ChainSdkError::ConfigError(
                "chain-owner signed-read client requires at least one pinned AnchorProof trust root"
                    .into(),
            ));
        }
        let endpoint = endpoint.into();
        let endpoint = endpoint.trim().trim_end_matches('/').to_string();
        let (http, transport_info) = transport.build_strict_transport(&endpoint)?;
        Ok(Self {
            endpoint,
            anchor_proof_roots,
            http,
            transport: transport_info,
        })
    }

    /// Normalized chain-owner base endpoint.
    #[must_use]
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Pinned chain-owner AnchorProof trust roots.
    #[must_use]
    pub fn anchor_proof_roots(&self) -> &AnchorProofRoots {
        &self.anchor_proof_roots
    }

    /// Non-secret summary of the validated strict transport.
    #[must_use]
    pub fn transport_info(&self) -> &ProfileHostTransportInfo {
        &self.transport
    }

    fn url(&self, path_segments: &[&str], nonce: &str) -> Result<Url, ChainSdkError> {
        let mut url = Url::parse(&self.endpoint).map_err(|error| {
            ChainSdkError::ConfigError(format!("invalid chain-owner endpoint: {error}"))
        })?;
        {
            let mut segments = url.path_segments_mut().map_err(|()| {
                ChainSdkError::ConfigError(
                    "chain-owner endpoint cannot be used as a base URL".into(),
                )
            })?;
            segments.pop_if_empty();
            for segment in path_segments {
                segments.push(segment);
            }
        }
        url.query_pairs_mut().append_pair("nonce", nonce);
        Ok(url)
    }

    async fn get_signed_json<T: DeserializeOwned>(
        &self,
        url: Url,
        context: &str,
        not_found: impl FnOnce() -> ChainSdkError,
    ) -> Result<T, ChainSdkError> {
        let response = self
            .http
            .get(url)
            .header(reqwest::header::CACHE_CONTROL, "no-store")
            .send()
            .await
            .map_err(|error| ChainSdkError::NetworkError(format!("{context}: {error}")))?;
        let status = response.status();
        let no_store = has_no_store_cache_control(response.headers());
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .map(str::to_owned);
        let body = read_bounded_body(response, context).await?;
        if status.is_redirection() {
            return Err(chain_owner_rejection(status, &body, context));
        }
        let is_success = status.is_success();
        if !no_store {
            return Err(if is_success {
                ChainSdkError::AttestationInvalid(format!(
                    "{context}: success response is missing Cache-Control: no-store"
                ))
            } else {
                ChainSdkError::ChainUnavailable(format!(
                    "{context}: non-success response is missing Cache-Control: no-store; refusing an unsigned error"
                ))
            });
        }
        let is_json = content_type.as_deref().is_some_and(|value| {
            value
                .split(';')
                .next()
                .unwrap_or_default()
                .trim()
                .eq_ignore_ascii_case("application/json")
        });
        if !is_json {
            return Err(if is_success {
                ChainSdkError::AttestationInvalid(format!(
                    "{context}: success response Content-Type must be application/json"
                ))
            } else {
                ChainSdkError::ChainUnavailable(format!(
                    "{context}: non-success response Content-Type must be application/json; refusing an unsigned error"
                ))
            });
        }
        if status == reqwest::StatusCode::NOT_FOUND {
            if !crate::profile_host::is_chain_owner_error_envelope(&body) {
                return Err(ChainSdkError::ChainUnavailable(format!(
                    "{context}: HTTP 404 response is not a valid chain-owner error envelope; refusing semantic absence"
                )));
            }
            return Err(not_found());
        }
        if !is_success {
            return Err(chain_owner_rejection(status, &body, context));
        }
        serde_json::from_slice(&body).map_err(|error| {
            ChainSdkError::AttestationInvalid(format!(
                "{context}: response is not valid JSON: {error}"
            ))
        })
    }

    /// Fetch and verify one Provider record using an explicit nonce and trusted clock.
    ///
    /// The nonce must be exactly 64 lowercase hex characters and must not be reused. The proof is
    /// verified under the client's pinned AnchorProof roots, with exact Provider ID binding,
    /// exact nonce binding and the 300-second freshness window evaluated at `now`. The record is
    /// returned for any state (active, suspended or revoked); the caller applies its own state
    /// and validity policy.
    pub async fn person_provider_attested_with_nonce_at(
        &self,
        provider_id: &str,
        nonce: &str,
        now: u64,
    ) -> Result<VerifiedPersonProviderAttestation, ChainSdkError> {
        crate::validate_person_provider_id(provider_id)?;
        validate_nonce("attestation nonce", nonce, 64)?;
        let url = self.url(&["person-providers", provider_id, "attested"], nonce)?;
        let attested: AttestedPersonProvider = self
            .get_signed_json::<StrictAttestedPersonProvider>(
                url,
                PERSON_PROVIDER_ATTESTED_CONTEXT,
                || ChainSdkError::PersonProviderNotFound(provider_id.to_string()),
            )
            .await?
            .into();
        let record = verify_person_provider_at(
            &self.anchor_proof_roots,
            provider_id,
            nonce,
            &attested,
            now,
        )?;
        Ok(VerifiedPersonProviderAttestation {
            proof: attested.proof,
            provider_json: attested.provider_json,
            record,
        })
    }

    /// Fetch and verify one Provider record with a fresh CSPRNG 64-hex nonce at `now`.
    pub async fn person_provider_attested_at(
        &self,
        provider_id: &str,
        now: u64,
    ) -> Result<VerifiedPersonProviderAttestation, ChainSdkError> {
        let nonce = crate::attestation::fresh_hex_attestation_nonce()?;
        self.person_provider_attested_with_nonce_at(provider_id, &nonce, now)
            .await
    }

    /// Fetch and verify one Provider record with a fresh 64-hex nonce at the local wall clock.
    ///
    /// Prefer [`Self::person_provider_attested_at`] when the caller owns one consistent trusted
    /// time for a multi-read gate.
    pub async fn person_provider_attested(
        &self,
        provider_id: &str,
    ) -> Result<VerifiedPersonProviderAttestation, ChainSdkError> {
        self.person_provider_attested_at(provider_id, now_unix())
            .await
    }

    /// Fetch and verify one ServiceIdentity using an explicit nonce and trusted clock.
    ///
    /// `service_id` must be a canonical bare `did:web` ServiceID. The `ServiceAttestation-v1`
    /// proof is verified under the client's pinned AnchorProof roots, with exact ServiceID,
    /// nonce and 300-second freshness binding evaluated at `now`. The complete signed identity,
    /// including every active, revoked or expired role binding and every scope, is returned
    /// unchanged; this method does not apply service-state, role or scope policy.
    ///
    /// A `404` is an error, never a verified absence. Unsigned, proxy or malformed error
    /// responses fail closed as [`ChainSdkError::ChainUnavailable`]; only a well-formed
    /// no-store JSON chain-owner error envelope is mapped to [`ChainSdkError::ServiceIdentityNotFound`].
    pub async fn service_identity_attested_with_nonce_at(
        &self,
        service_id: &str,
        nonce: &str,
        now: u64,
    ) -> Result<VerifiedServiceIdentityAttestation, ChainSdkError> {
        validate_service_id(service_id)?;
        validate_nonce("attestation nonce", nonce, 64)?;
        let url = self.url(&["services", service_id, "attested"], nonce)?;
        let attested: AttestedService = self
            .get_signed_json::<StrictAttestedService>(
                url,
                SERVICE_IDENTITY_ATTESTED_CONTEXT,
                || ChainSdkError::ServiceIdentityNotFound(service_id.to_string()),
            )
            .await?
            .into();
        let identity = verify_service_identity_at(
            &self.anchor_proof_roots,
            service_id,
            nonce,
            &attested,
            now,
        )?;
        Ok(VerifiedServiceIdentityAttestation {
            proof: attested.proof,
            service_json: attested.service_json,
            identity,
        })
    }

    /// Fetch and verify one ServiceIdentity with a fresh CSPRNG 64-hex nonce at `now`.
    pub async fn service_identity_attested_at(
        &self,
        service_id: &str,
        now: u64,
    ) -> Result<VerifiedServiceIdentityAttestation, ChainSdkError> {
        let nonce = crate::attestation::fresh_hex_attestation_nonce()?;
        self.service_identity_attested_with_nonce_at(service_id, &nonce, now)
            .await
    }

    /// Fetch and verify one ServiceIdentity with a fresh 64-hex nonce at the local wall clock.
    ///
    /// Prefer [`Self::service_identity_attested_at`] when the caller owns one consistent trusted
    /// time for a multi-read gate.
    pub async fn service_identity_attested(
        &self,
        service_id: &str,
    ) -> Result<VerifiedServiceIdentityAttestation, ChainSdkError> {
        self.service_identity_attested_at(service_id, now_unix())
            .await
    }

    /// Fetch and verify the Service HostBinding for an exact ServiceID and HostID.
    ///
    /// `service_id` must be a canonical bare `did:web` ServiceID and `host_id` an Ed25519
    /// `did:key` HostID. The `ServiceHostBindingAttestation-v1` proof is verified under the
    /// client's pinned AnchorProof roots, binding the exact ServiceID and HostID, nonce and
    /// 300-second freshness at `now`. The returned evidence is not lifecycle-filtered by this
    /// layer: callers apply their own state, validity, scope and HostKeyBinding policy.
    ///
    /// This ID-only form cannot bind the HostKeyBinding hash because the route carries only
    /// ServiceID and HostID. Callers with a configured [`crate::HostRef`] must use
    /// [`Self::service_host_binding_attested_for_host_with_nonce_at`] to bind the exact HostID
    /// and HostKeyBinding hash.
    ///
    /// Any `404` or other non-success response is an error and never an absence: unsigned error
    /// responses are not evidence that a binding does not exist. Non-success responses must carry
    /// `Cache-Control: no-store` and `Content-Type: application/json`; a `404` must additionally
    /// carry a valid chain-owner error envelope. Unsigned, proxy or malformed error responses map
    /// to [`ChainSdkError::ChainUnavailable`]. A `404` carrying a valid chain-owner error envelope
    /// also maps to [`ChainSdkError::ChainUnavailable`] because absence is not signed evidence.
    pub async fn service_host_binding_attested_with_nonce_at(
        &self,
        service_id: &str,
        host_id: &str,
        nonce: &str,
        now: u64,
    ) -> Result<VerifiedServiceHostBindingAttestation, ChainSdkError> {
        validate_service_id(service_id)?;
        validate_host_id(host_id)?;
        validate_nonce("attestation nonce", nonce, 64)?;
        let url = self.url(
            &["services", service_id, "host-bindings", host_id, "attested"],
            nonce,
        )?;
        let attested: AttestedServiceHostBinding = self
            .get_signed_json::<StrictAttestedServiceHostBinding>(
                url,
                SERVICE_HOST_BINDING_ATTESTED_CONTEXT,
                || service_host_binding_unavailable(service_id, host_id),
            )
            .await?
            .into();
        let binding = verify_service_host_binding_at(
            &self.anchor_proof_roots,
            service_id,
            host_id,
            nonce,
            &attested,
            now,
        )?;
        Ok(VerifiedServiceHostBindingAttestation {
            proof: attested.proof,
            binding_json: attested.binding_json,
            binding,
        })
    }

    /// Fetch and verify the Service HostBinding with a fresh CSPRNG 64-hex nonce at `now`.
    pub async fn service_host_binding_attested_at(
        &self,
        service_id: &str,
        host_id: &str,
        now: u64,
    ) -> Result<VerifiedServiceHostBindingAttestation, ChainSdkError> {
        let nonce = crate::attestation::fresh_hex_attestation_nonce()?;
        self.service_host_binding_attested_with_nonce_at(service_id, host_id, &nonce, now)
            .await
    }

    /// Fetch and verify the Service HostBinding with a fresh 64-hex nonce at the local wall clock.
    ///
    /// Prefer [`Self::service_host_binding_attested_at`] when the caller owns one consistent
    /// trusted time for a multi-read gate.
    pub async fn service_host_binding_attested(
        &self,
        service_id: &str,
        host_id: &str,
    ) -> Result<VerifiedServiceHostBindingAttestation, ChainSdkError> {
        self.service_host_binding_attested_at(service_id, host_id, now_unix())
            .await
    }

    /// Fetch and verify a Service HostBinding bound to the configured [`crate::HostRef`].
    ///
    /// This is the preferred strict HostBinding read when the caller knows the expected
    /// HostID and HostKeyBinding hash. The signed evidence must match both exact identifiers;
    /// a different HostKeyBinding hash is rejected even if it is a syntactically valid digest.
    /// The route, response-header, 404 and proof rules are the same as
    /// [`Self::service_host_binding_attested_with_nonce_at`].
    pub async fn service_host_binding_attested_for_host_with_nonce_at(
        &self,
        service_id: &str,
        expected_host: &crate::HostRef,
        nonce: &str,
        now: u64,
    ) -> Result<VerifiedServiceHostBindingAttestation, ChainSdkError> {
        validate_service_id(service_id)?;
        validate_host_id(&expected_host.host_id)?;
        validate_nonce("attestation nonce", nonce, 64)?;
        let url = self.url(
            &[
                "services",
                service_id,
                "host-bindings",
                &expected_host.host_id,
                "attested",
            ],
            nonce,
        )?;
        let attested: AttestedServiceHostBinding = self
            .get_signed_json::<StrictAttestedServiceHostBinding>(
                url,
                SERVICE_HOST_BINDING_ATTESTED_CONTEXT,
                || service_host_binding_unavailable(service_id, &expected_host.host_id),
            )
            .await?
            .into();
        let binding = verify_service_host_binding_for_host_at(
            &self.anchor_proof_roots,
            service_id,
            expected_host,
            nonce,
            &attested,
            now,
        )?;
        Ok(VerifiedServiceHostBindingAttestation {
            proof: attested.proof,
            binding_json: attested.binding_json,
            binding,
        })
    }

    /// Fetch and verify a Service HostBinding bound to `expected_host` at `now`.
    pub async fn service_host_binding_attested_for_host_at(
        &self,
        service_id: &str,
        expected_host: &crate::HostRef,
        now: u64,
    ) -> Result<VerifiedServiceHostBindingAttestation, ChainSdkError> {
        let nonce = crate::attestation::fresh_hex_attestation_nonce()?;
        self.service_host_binding_attested_for_host_with_nonce_at(
            service_id,
            expected_host,
            &nonce,
            now,
        )
        .await
    }

    /// Fetch and verify a Service HostBinding bound to `expected_host` at the local wall clock.
    pub async fn service_host_binding_attested_for_host(
        &self,
        service_id: &str,
        expected_host: &crate::HostRef,
    ) -> Result<VerifiedServiceHostBindingAttestation, ChainSdkError> {
        self.service_host_binding_attested_for_host_at(service_id, expected_host, now_unix())
            .await
    }

    /// Fetch and verify one Anchor attestation using an explicit nonce and trusted clock.
    ///
    /// This verifies only the `AnchorProof-v1` proof (including signer/root, nonce, domain,
    /// exact anchor ID and freshness). It returns revoked or expired records unchanged so the
    /// caller can apply its own anchor lifecycle policy. Claim-specific checks such as
    /// `IssuedVc` payload binding are available through [`Self::anchor_attested_issued_vc_at`].
    pub async fn anchor_attested_with_nonce_at(
        &self,
        anchor_id: &str,
        nonce: &str,
        now: u64,
    ) -> Result<VerifiedAnchorAttestation, ChainSdkError> {
        validate_anchor_id(anchor_id)?;
        validate_nonce("attestation nonce", nonce, 64)?;
        let url = self.url(&["anchors", anchor_id, "attested"], nonce)?;
        let attested: AttestedAnchor = self
            .get_signed_json::<StrictAttestedAnchor>(url, ANCHOR_ATTESTED_CONTEXT, || {
                ChainSdkError::AnchorNotFound(anchor_id.to_string())
            })
            .await?
            .into();
        let anchor = verify_anchor_at(&self.anchor_proof_roots, anchor_id, nonce, &attested, now)?;
        Ok(VerifiedAnchorAttestation {
            proof: attested.proof,
            anchor_json: attested.anchor_json,
            anchor,
        })
    }

    /// Fetch and verify one Anchor attestation with a fresh CSPRNG 64-hex nonce at `now`.
    pub async fn anchor_attested_at(
        &self,
        anchor_id: &str,
        now: u64,
    ) -> Result<VerifiedAnchorAttestation, ChainSdkError> {
        let nonce = crate::attestation::fresh_hex_attestation_nonce()?;
        self.anchor_attested_with_nonce_at(anchor_id, &nonce, now)
            .await
    }

    /// Fetch and verify one Anchor attestation with a fresh 64-hex nonce at the local wall clock.
    ///
    /// Prefer [`Self::anchor_attested_at`] when the caller owns one consistent trusted time.
    pub async fn anchor_attested(
        &self,
        anchor_id: &str,
    ) -> Result<VerifiedAnchorAttestation, ChainSdkError> {
        self.anchor_attested_at(anchor_id, now_unix()).await
    }

    /// Fetch and verify an Anchor plus the typed `IssuedVc` claim for `credential` at `now`.
    ///
    /// This is the explicit opt-in `IssuedVc` helper. It generates a fresh nonce, requires a
    /// fresh proof, and runs did-sdk's `AnchorVerifier` with `IssuedVcClaimVerifier`, which also
    /// requires the Anchor to be unrevoked and unexpired at `now` and binds the exact VC id,
    /// issuer and payload hash. It does not verify the VC's own issuer proof, credential status,
    /// receipt or authority-key policy; those remain the caller's checks.
    pub async fn anchor_attested_issued_vc_at(
        &self,
        anchor_id: &str,
        credential: &VerifiableCredential,
        now: u64,
    ) -> Result<VerifiedAnchorAttestation, ChainSdkError> {
        validate_anchor_id(anchor_id)?;
        let nonce = crate::attestation::fresh_hex_attestation_nonce()?;
        let url = self.url(&["anchors", anchor_id, "attested"], &nonce)?;
        let attested: AttestedAnchor = self
            .get_signed_json::<StrictAttestedAnchor>(url, ANCHOR_ATTESTED_CONTEXT, || {
                ChainSdkError::AnchorNotFound(anchor_id.to_string())
            })
            .await?
            .into();
        ensure_anchor_signature_shape(&attested.proof)?;
        ensure_anchor_fresh(&attested.proof, now)?;
        let evidence = AnchorEvidence {
            anchor_json: attested.anchor_json.clone(),
            proof: attested.proof.clone(),
        };
        let mut verifier = AnchorVerifier::new(self.anchor_proof_roots.clone());
        verifier
            .register_claim_verifier(Box::new(IssuedVcClaimVerifier))
            .map_err(|error| {
                ChainSdkError::AttestationInvalid(format!("issued VC anchor verifier: {error}"))
            })?;
        let context = AnchorClaimContext::IssuedVc { vc: credential };
        verifier
            .verify(
                &evidence,
                &Expectation::new(anchor_id, &nonce),
                &context,
                now,
            )
            .map_err(|error| {
                ChainSdkError::AttestationInvalid(format!("issued VC anchor evidence: {error}"))
            })?;
        let anchor = parse_strict_anchor_record(&attested.anchor_json, "anchor proof")?;
        Ok(VerifiedAnchorAttestation {
            proof: attested.proof,
            anchor_json: attested.anchor_json,
            anchor,
        })
    }

    /// Local-wall-clock wrapper around [`Self::anchor_attested_issued_vc_at`].
    pub async fn anchor_attested_issued_vc(
        &self,
        anchor_id: &str,
        credential: &VerifiableCredential,
    ) -> Result<VerifiedAnchorAttestation, ChainSdkError> {
        self.anchor_attested_issued_vc_at(anchor_id, credential, now_unix())
            .await
    }
}

fn validate_anchor_id(anchor_id: &str) -> Result<(), ChainSdkError> {
    let valid = !anchor_id.is_empty()
        && anchor_id.len() <= MAX_ANCHOR_ID_BYTES
        && anchor_id != "."
        && anchor_id != ".."
        && anchor_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b':'));
    if !valid {
        return Err(ChainSdkError::InvalidArgument(format!(
            "anchor_id must be 1..={MAX_ANCHOR_ID_BYTES} ASCII letters, digits, '.', '_', '-' or ':' and must not be '.' or '..'"
        )));
    }
    Ok(())
}

fn validate_host_id(host_id: &str) -> Result<(), ChainSdkError> {
    did_sdk::host::validate_host_id_shape(host_id).map_err(|error| {
        ChainSdkError::InvalidArgument(format!(
            "host_id must be a valid Ed25519 did:key HostID: {error}"
        ))
    })
}

fn verify_person_provider_at(
    roots: &AnchorProofRoots,
    provider_id: &str,
    nonce: &str,
    attested: &AttestedPersonProvider,
    now: u64,
) -> Result<PersonProviderRecord, ChainSdkError> {
    if !roots.contains(&attested.proof.signer) {
        return Err(ChainSdkError::AttestationInvalid(
            "person provider attestation signer is not a trusted chain-owner AnchorProof root"
                .into(),
        ));
    }
    crate::attestation::verify_attested_person_provider_at(
        attested,
        Some(provider_id),
        nonce,
        &attested.proof.signer,
        now,
    )
}

fn verify_service_identity_at(
    roots: &AnchorProofRoots,
    service_id: &str,
    nonce: &str,
    attested: &AttestedService,
    now: u64,
) -> Result<ServiceIdentity, ChainSdkError> {
    if !roots.contains(&attested.proof.signer) {
        return Err(ChainSdkError::AttestationInvalid(
            "service identity attestation signer is not a trusted chain-owner AnchorProof root"
                .into(),
        ));
    }
    crate::verify_attested_service_at(attested, service_id, nonce, &attested.proof.signer, now)
}

fn verify_service_host_binding_at(
    roots: &AnchorProofRoots,
    service_id: &str,
    host_id: &str,
    nonce: &str,
    attested: &AttestedServiceHostBinding,
    now: u64,
) -> Result<ServiceHostBindingEvidence, ChainSdkError> {
    if !roots.contains(&attested.proof.signer) {
        return Err(ChainSdkError::AttestationInvalid(
            "service host binding attestation signer is not a trusted chain-owner AnchorProof root"
                .into(),
        ));
    }
    crate::verify_attested_service_host_binding_ids_at(
        attested,
        service_id,
        host_id,
        nonce,
        &attested.proof.signer,
        now,
    )
}

fn verify_service_host_binding_for_host_at(
    roots: &AnchorProofRoots,
    service_id: &str,
    expected_host: &crate::HostRef,
    nonce: &str,
    attested: &AttestedServiceHostBinding,
    now: u64,
) -> Result<ServiceHostBindingEvidence, ChainSdkError> {
    if !roots.contains(&attested.proof.signer) {
        return Err(ChainSdkError::AttestationInvalid(
            "service host binding attestation signer is not a trusted chain-owner AnchorProof root"
                .into(),
        ));
    }
    crate::verify_attested_service_host_binding_at(
        attested,
        service_id,
        expected_host,
        nonce,
        &attested.proof.signer,
        now,
    )
}

fn service_host_binding_unavailable(service_id: &str, host_id: &str) -> ChainSdkError {
    ChainSdkError::ChainUnavailable(format!(
        "service host binding read returned HTTP 404 for service {service_id} and host {host_id}; unsigned absence is not accepted"
    ))
}

fn ensure_anchor_fresh(proof: &AnchorProof, now: u64) -> Result<(), ChainSdkError> {
    if proof.attested_at.abs_diff(now) > ATTESTATION_MAX_CLOCK_SKEW_SECS {
        return Err(ChainSdkError::AttestationInvalid(format!(
            "anchor proof attested_at {} is outside the accepted {}-second freshness window at {now}",
            proof.attested_at, ATTESTATION_MAX_CLOCK_SKEW_SECS
        )));
    }
    Ok(())
}

fn ensure_anchor_signature_shape(proof: &AnchorProof) -> Result<(), ChainSdkError> {
    if proof.signature.len() != 128
        || !proof
            .signature
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(ChainSdkError::AttestationInvalid(
            "anchor proof signature must be exactly 128 lowercase hex characters".into(),
        ));
    }
    Ok(())
}

fn parse_strict_anchor_record(
    anchor_json: &str,
    context: &str,
) -> Result<AnchorRecord, ChainSdkError> {
    serde_json::from_str::<StrictAnchorRecord>(anchor_json)
        .map(Into::into)
        .map_err(|error| ChainSdkError::AttestationInvalid(format!("{context}: {error}")))
}

fn verify_anchor_at(
    roots: &AnchorProofRoots,
    anchor_id: &str,
    nonce: &str,
    attested: &AttestedAnchor,
    now: u64,
) -> Result<AnchorRecord, ChainSdkError> {
    ensure_anchor_signature_shape(&attested.proof)?;
    ensure_anchor_fresh(&attested.proof, now)?;
    let evidence = AnchorEvidence {
        anchor_json: attested.anchor_json.clone(),
        proof: attested.proof.clone(),
    };
    AnchorProofV1Verifier
        .verify(&evidence, &Expectation::new(anchor_id, nonce), roots)
        .map_err(|error| ChainSdkError::AttestationInvalid(format!("anchor proof: {error}")))?;
    parse_strict_anchor_record(&attested.anchor_json, "anchor proof")
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}
