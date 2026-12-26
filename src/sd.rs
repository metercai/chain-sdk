//! VC-native salted-hash selective disclosure on top of `did-sdk` 0.5.
//!
//! Contract (see `docs/ChainSdk-Interface-Contract.md`):
//!
//! - **Hashing (sd-v2)**: delegated to `did-sdk` (`Disclosure::hash_string`).
//! - **VC** is `did_sdk::VerifiableCredential`; the service-issued credential
//!   anchor is stored in top-level `anchor_id`, while optional standard
//!   `credentialStatus.anchorId` references fact anchors.
//! - **VP** is `did_sdk::VerifiablePresentation` with `disclosures: Some(..)`
//!   and is verified with did-sdk `verify_vp` (`VP-SD-v1` signing
//!   input, including holder signature, challenge and VC signatures).
//! - **Anchor**: `payload_hash` uses the anchor-layer BLAKE2b convention over
//!   the VC without `proof` / `anchor_id` (the id does not exist yet when the
//!   anchor is created; it is covered by the issuer signature instead).
//! - **Service issuance**: VC body, SD split/hash, signing input and proof are
//!   built by `did_sdk::DidSdk::issue_service_vc`; chain-sdk supplies the
//!   issuer signer, anchor provider and host confirmation policy.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use did_sdk::anchor::{AnchorVerificationError, verify_anchor_active, verify_vc_anchor_binding};
use did_sdk::keyvault_core::signing_input::{issued_vc_v1, vp_sd_v1};
use did_sdk::{
    AnchorClaimContext, AnchorEvidence, AnchorIntent, AnchorProofRoots, AnchorProofV1Verifier,
    AnchorProofVerifier, AnchorVerifier, CredentialAnchorProvider, CredentialIssuer,
    CredentialStatus, Expectation, IssuedVcClaimVerifier, ServiceCredentialRequest,
    ServiceIssuedCredential,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::did_adapter::DidPort;
use crate::types::{
    AnchorCreateOptions, AnchorRecord, AnchorSubject, AnchorType, ParticipantRecord,
};
use crate::{ChainSdk, ChainSdkError};

/// Re-export of `did_sdk::Disclosure` (`[salt, name, value]`).
pub use did_sdk::Disclosure as SdDisclosure;
/// Re-export of `did_sdk::VerifiablePresentation` (`disclosures` optional).
pub type SdPresentation = did_sdk::VerifiablePresentation;

/// `_sd_alg` value supported by this crate; the source of truth is did-sdk.
pub const SD_ALG: &str = did_sdk::sd::SD_ALG;

const MAX_SD_CREDENTIALS: usize = 8;
const MAX_STATUS_ENTRIES: usize = 8;
const MAX_TOTAL_STATUS_ANCHORS: usize = 32;
const MAX_IDEMPOTENCY_KEY_LEN: usize = 128;

/// Issuance request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SdIssueRequest {
    /// VC type (appended after `VerifiableCredential`).
    pub credential_type: String,
    /// Holder DID (`credentialSubject.id`).
    pub subject_did: String,
    /// Claims that are always disclosed (plaintext).
    pub mandatory_claims: Map<String, Value>,
    /// Claims that can be selectively disclosed.
    pub disclosable_claims: Vec<(String, Value)>,
    /// Anchor type (must be registered on chain).
    pub anchor_type: AnchorType,
    /// Anchor validity (Unix seconds; `0` = permanent).
    pub valid_until: u64,
    /// Optional M3 scoped-anchor inputs (subject, public payload, service_id).
    #[serde(default)]
    pub anchor_options: AnchorCreateOptions,
    /// Optional host-supplied stable idempotency key. If absent, chain-sdk
    /// generates one for the issuance attempt; supply this for recovery across
    /// caller-level retries/restarts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key: Option<String>,
    /// VC expiration (RFC3339; `None` = no expiration).
    pub expiration_date: Option<String>,
    /// Optional standard W3C `credentialStatus` object/array, passed through
    /// to did-sdk. chain-sdk does not resolve it during issuance.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_status: Option<Value>,
}

/// Issuance result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SdIssuedCredential {
    /// VC with `_sd`, `anchor_id` and `proof`.
    pub credential: did_sdk::VerifiableCredential,
    /// All disclosures (delivered to the holder).
    pub disclosures: Vec<SdDisclosure>,
    /// On-chain anchor id.
    pub anchor_id: String,
    /// Anchor payload hash (`blake2b:` prefix).
    pub payload_hash: String,
}

/// Session parameters expected by the verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SdExpected {
    /// Expected challenge.
    pub challenge: String,
    /// Expected domain.
    pub domain: String,
}

/// Verification result.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SdVerificationReport {
    /// Whether all checks passed.
    pub verified: bool,
    /// Anchor id of the first credential.
    pub anchor_id: String,
    /// Disclosed attributes.
    pub disclosed: BTreeMap<String, Value>,
    /// Number of attributes that were not disclosed.
    pub undisclosed_count: usize,
    /// Credential-anchor id per presented credential, aligned with the VP order.
    #[serde(default)]
    pub credential_anchor_ids: Vec<String>,
    /// Disclosed attributes grouped per presented credential.
    #[serde(default)]
    pub credential_disclosures: Vec<BTreeMap<String, Value>>,
}

/// Selective disclosure capability (`ChainSdk` supertrait).
#[async_trait]
pub trait SelectiveDisclosure: Send + Sync {
    /// Issue an SD credential: salted hashes, anchor, issuer proof.
    async fn issue_sd_credential(
        self: Arc<Self>,
        request: SdIssueRequest,
    ) -> Result<SdIssuedCredential, ChainSdkError>;

    /// Verify an SD presentation with trusted AnchorProof roots.
    ///
    /// This is the only SD verification entrypoint that verifies chain-owner AnchorProofs and
    /// participant attestations against the Host-signed trust-root set. The no-roots method is
    /// retained only for the trusted in-process Mock backend; Centralized rejects it.
    async fn verify_sd_presentation_with_roots(
        &self,
        presentation: &SdPresentation,
        expected: &SdExpected,
        anchor_proof_roots: &AnchorProofRoots,
    ) -> Result<SdVerificationReport, ChainSdkError>;

    /// Verify an SD presentation (holder/VC proofs, disclosures, anchor).
    ///
    /// Centralized rejects this no-roots entrypoint; use `verify_sd_presentation_with_roots`.
    async fn verify_sd_presentation(
        &self,
        presentation: &SdPresentation,
        expected: &SdExpected,
    ) -> Result<SdVerificationReport, ChainSdkError>;
}

/// Compute a disclosure digest (same as `did-sdk` v0.2).
pub fn disclosure_digest(disclosure: &SdDisclosure) -> Result<String, ChainSdkError> {
    disclosure
        .hash_string()
        .map_err(crate::did_adapter::map_did_err)
}

/// `payload_hash` for anchoring: VC without `proof` and `anchor_id`.
///
/// Delegates to `did_sdk::anchor_payload_hash` so the two SDKs cannot drift.
pub fn payload_hash(credential: &did_sdk::VerifiableCredential) -> Result<String, ChainSdkError> {
    did_sdk::anchor_payload_hash(credential).map_err(crate::did_adapter::map_did_err)
}

/// `IssuedVc-v1` signing input (must match `did-sdk` `verify_vc`).
pub fn vc_signing_input(
    credential: &did_sdk::VerifiableCredential,
) -> Result<Vec<u8>, ChainSdkError> {
    let hash =
        did_sdk::vc_hash_without_proof(credential).map_err(crate::did_adapter::map_did_err)?;
    let subject = credential
        .credential_subject
        .get("id")
        .and_then(Value::as_str)
        .unwrap_or(&credential.issuer);
    let credential_type = credential
        .types
        .last()
        .map(String::as_str)
        .unwrap_or("SelfAssertedCredential");
    Ok(issued_vc_v1(
        &credential.issuer,
        subject,
        credential_type,
        &hash,
    ))
}

/// `VP-SD-v1` signing input (must match `did-sdk` v0.2).
pub fn vp_signing_input(
    holder: &str,
    challenge: &str,
    domain: &str,
    credentials: &[did_sdk::VerifiableCredential],
    disclosures: &[SdDisclosure],
) -> Result<Vec<u8>, ChainSdkError> {
    let disclosures_hash =
        did_sdk::sd::disclosures_hash(disclosures).map_err(crate::did_adapter::map_did_err)?;
    let mut vc_hashes = Vec::with_capacity(credentials.len());
    for credential in credentials {
        vc_hashes.push(did_sdk::vc_hash(credential).map_err(crate::did_adapter::map_did_err)?);
    }
    Ok(vp_sd_v1(
        holder,
        challenge,
        domain,
        &disclosures_hash,
        &vc_hashes,
    ))
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Unix seconds → RFC3339 UTC.
pub fn rfc3339_utc(timestamp: u64) -> String {
    let days = (timestamp / 86_400) as i64;
    let seconds = timestamp % 86_400;
    let hour = seconds / 3_600;
    let minute = (seconds % 3_600) / 60;
    let second = seconds % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = mp + if mp < 10 { 3 } else { -9 };
    let year = if month <= 2 { year + 1 } else { year };

    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

#[derive(Default)]
struct IssuanceContext {
    source_error: Mutex<Option<ChainSdkError>>,
    anchor_id: Mutex<Option<String>>,
}

impl IssuanceContext {
    fn record_error(&self, error: ChainSdkError) {
        let mut guard = self
            .source_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if guard.is_none() {
            *guard = Some(error);
        }
    }

    fn record_anchor(&self, anchor_id: String) {
        *self
            .anchor_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(anchor_id);
    }

    fn take_error(&self) -> Option<ChainSdkError> {
        self.source_error
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    fn take_anchor(&self) -> Option<String> {
        self.anchor_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    fn peek_anchor(&self) -> Option<String> {
        self.anchor_id
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone()
    }
}

fn generate_idempotency_key() -> Result<String, ChainSdkError> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| {
        ChainSdkError::ChainUnavailable(format!("idempotency key entropy: {error}"))
    })?;
    Ok(hex::encode(bytes))
}

fn validate_idempotency_key(key: &str) -> Result<(), ChainSdkError> {
    if key.is_empty()
        || key.len() > MAX_IDEMPOTENCY_KEY_LEN
        || !key.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(ChainSdkError::InvalidArgument(format!(
            "idempotency_key must be 1..={MAX_IDEMPOTENCY_KEY_LEN} visible ASCII characters"
        )));
    }
    Ok(())
}

fn resolve_idempotency_key(request: &SdIssueRequest) -> Result<String, ChainSdkError> {
    let top_level = request.idempotency_key.as_deref();
    let nested = request.anchor_options.idempotency_key.as_deref();
    if let (Some(top_level), Some(nested)) = (top_level, nested) {
        if top_level != nested {
            return Err(ChainSdkError::InvalidArgument(
                "SdIssueRequest.idempotency_key and anchor_options.idempotency_key differ".into(),
            ));
        }
    }
    match top_level.or(nested) {
        Some(key) => {
            validate_idempotency_key(key)?;
            Ok(key.to_string())
        }
        None => generate_idempotency_key(),
    }
}

fn parse_anchor_intent(
    intent: &AnchorIntent,
) -> Result<(AnchorType, u64, AnchorCreateOptions), ChainSdkError> {
    let anchor_type =
        serde_json::from_value::<AnchorType>(intent.anchor_type.clone()).map_err(|error| {
            ChainSdkError::InvalidArgument(format!("invalid anchor intent type: {error}"))
        })?;
    let subject = intent
        .subject
        .clone()
        .map(serde_json::from_value::<AnchorSubject>)
        .transpose()
        .map_err(|error| {
            ChainSdkError::InvalidArgument(format!("invalid anchor subject: {error}"))
        })?;
    Ok((
        anchor_type,
        intent.valid_until,
        AnchorCreateOptions {
            subject,
            public_payload: intent.public_payload.clone(),
            service_id: intent.service_id.clone(),
            idempotency_key: intent.idempotency_key.clone(),
            profile: None,
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        },
    ))
}

/// chain-sdk issuer signer adapter for did-sdk service issuance.
struct ChainCredentialIssuer<C: ChainSdk + 'static> {
    sdk: Arc<C>,
    issuer: String,
    context: Arc<IssuanceContext>,
}

#[async_trait]
impl<C: ChainSdk + 'static> CredentialIssuer for ChainCredentialIssuer<C> {
    fn issuer_did(&self) -> &str {
        &self.issuer
    }

    async fn sign_credential(
        &self,
        signing_input: &[u8],
    ) -> Result<did_sdk::Signature, did_sdk::DidSdkError> {
        match self
            .sdk
            .sign_participant_assertion(signing_input, crate::types::AssertionPurpose::VcIssuance)
            .await
        {
            Ok(signature) => Ok(did_sdk::Signature(signature.0)),
            Err(error) => {
                self.context.record_error(error);
                Err(did_sdk::DidSdkError::SigningFailed(
                    "chain-sdk issuer signer failed".into(),
                ))
            }
        }
    }
}

/// chain-sdk anchor creation adapter for did-sdk service issuance.
struct ChainCredentialAnchorProvider<C: ChainSdk + 'static> {
    sdk: Arc<C>,
    intent: AnchorIntent,
    context: Arc<IssuanceContext>,
}

/// Revoke an anchor if issuance is cancelled/panics after anchor creation.
struct AnchorCleanupGuard<C: ChainSdk + 'static> {
    sdk: Arc<C>,
    context: Arc<IssuanceContext>,
    armed: bool,
}

impl<C: ChainSdk + 'static> AnchorCleanupGuard<C> {
    fn new(sdk: Arc<C>, context: Arc<IssuanceContext>) -> Self {
        Self {
            sdk,
            context,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl<C: ChainSdk + 'static> Drop for AnchorCleanupGuard<C> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let Some(anchor_id) = self.context.take_anchor() else {
            return;
        };
        let sdk = Arc::clone(&self.sdk);
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    if let Err(error) = sdk.revoke_anchor(&anchor_id).await {
                        tracing::warn!(
                            anchor_id = %anchor_id,
                            %error,
                            "failed to revoke cancelled issuance anchor"
                        );
                    }
                });
            }
            Err(_) => {
                tracing::warn!(
                    anchor_id = %anchor_id,
                    "cannot revoke cancelled issuance anchor without an async runtime"
                );
            }
        }
    }
}

#[async_trait]
impl<C: ChainSdk + 'static> CredentialAnchorProvider for ChainCredentialAnchorProvider<C> {
    fn anchor_intent(&self) -> AnchorIntent {
        self.intent.clone()
    }

    async fn create_anchor(
        &self,
        intent: &AnchorIntent,
        payload_hash: &str,
    ) -> Result<String, did_sdk::DidSdkError> {
        let (anchor_type, valid_until, options) = match parse_anchor_intent(intent) {
            Ok(parsed) => parsed,
            Err(error) => {
                self.context.record_error(error);
                return Err(did_sdk::DidSdkError::InvalidArgument(
                    "chain-sdk rejected anchor intent".into(),
                ));
            }
        };
        match self
            .sdk
            .create_anchor_with_options(anchor_type, payload_hash, valid_until, options)
            .await
        {
            Ok(anchor_id) => {
                self.context.record_anchor(anchor_id.clone());
                Ok(anchor_id)
            }
            Err(error) => {
                self.context.record_error(error);
                Err(did_sdk::DidSdkError::BackendUnavailable(
                    "chain-sdk anchor creation failed".into(),
                ))
            }
        }
    }
}

/// Shared issuance implementation.
///
/// VC body construction, SD splitting/hashing, signing input, proof, and
/// `credentialStatus` handling are delegated to did-sdk. chain-sdk only maps
/// its request, supplies the issuer/anchor adapters, and cleans up an anchor
/// if did-sdk fails after creating it.
pub(crate) async fn issue<C: ChainSdk + 'static>(
    sdk: Arc<C>,
    did: Arc<dyn DidPort>,
    request: SdIssueRequest,
) -> Result<SdIssuedCredential, ChainSdkError> {
    if !sdk.capabilities().vc_wallet {
        return Err(ChainSdkError::Unsupported(
            "vc_wallet capability is disabled".into(),
        ));
    }
    if !sdk.capabilities().issuer_signing {
        return Err(ChainSdkError::SignerUnavailable(
            "issuer_signing capability is disabled".into(),
        ));
    }
    let issuer = sdk.participant_did().to_string();
    if issuer.trim().is_empty() {
        return Err(ChainSdkError::ConfigError(
            "participant.controller_did is required for SD issuance".into(),
        ));
    }
    if request.anchor_type != AnchorType::IssuedVc {
        return Err(ChainSdkError::InvalidArgument(
            "SD credential issuance requires anchor_type IssuedVc".into(),
        ));
    }
    let idempotency_key = resolve_idempotency_key(&request)?;
    let anchor_intent = AnchorIntent {
        anchor_type: serde_json::to_value(&request.anchor_type).map_err(|error| {
            ChainSdkError::InvalidArgument(format!("serialize anchor intent type: {error}"))
        })?,
        valid_until: request.valid_until,
        subject: request
            .anchor_options
            .subject
            .as_ref()
            .map(serde_json::to_value)
            .transpose()
            .map_err(|error| {
                ChainSdkError::InvalidArgument(format!("serialize anchor subject: {error}"))
            })?,
        public_payload: request.anchor_options.public_payload.clone(),
        service_id: request.anchor_options.service_id.clone(),
        idempotency_key: Some(idempotency_key),
    };

    let mut subject = Map::new();
    subject.insert("id".into(), Value::String(request.subject_did.clone()));
    for reserved in ["id", "_sd", "_sd_alg"] {
        if request.mandatory_claims.contains_key(reserved) {
            return Err(ChainSdkError::InvalidArgument(format!(
                "reserved claim cannot be mandatory: {reserved}"
            )));
        }
    }
    for (key, value) in &request.mandatory_claims {
        subject.insert(key.clone(), value.clone());
    }

    if request.disclosable_claims.is_empty() {
        return Err(ChainSdkError::DisclosureMissing(
            "at least one disclosable claim is required".into(),
        ));
    }

    let mut seen = BTreeSet::new();
    let mut names = Vec::with_capacity(request.disclosable_claims.len());
    for (name, value) in &request.disclosable_claims {
        if !seen.insert(name.clone()) {
            return Err(ChainSdkError::DisclosureDuplicate(name.clone()));
        }
        if name == "id" {
            return Err(ChainSdkError::DisclosureMissing(
                "id is mandatory and cannot be disclosed selectively".into(),
            ));
        }
        if name == "_sd" || name == "_sd_alg" {
            return Err(ChainSdkError::InvalidArgument(format!(
                "reserved claim cannot be disclosed selectively: {name}"
            )));
        }
        if subject.contains_key(name) {
            return Err(ChainSdkError::InvalidArgument(format!(
                "claim appears in both mandatory and disclosable claims: {name}"
            )));
        }
        subject.insert(name.clone(), value.clone());
        names.push(name.clone());
    }

    let context = Arc::new(IssuanceContext::default());
    let issuer_provider = Arc::new(ChainCredentialIssuer {
        sdk: Arc::clone(&sdk),
        issuer,
        context: Arc::clone(&context),
    });
    let anchor_provider = Arc::new(ChainCredentialAnchorProvider {
        sdk: Arc::clone(&sdk),
        intent: anchor_intent,
        context: Arc::clone(&context),
    });
    let mut cleanup = AnchorCleanupGuard::new(Arc::clone(&sdk), Arc::clone(&context));
    let service_request = ServiceCredentialRequest {
        credential_type: request.credential_type,
        credential_subject: Value::Object(subject),
        disclosable: names,
        expiration_date: request.expiration_date,
        credential_status: request.credential_status,
    };

    let result = did
        .issue_service_vc(issuer_provider, service_request, Some(anchor_provider))
        .await;

    match result {
        Ok(ServiceIssuedCredential {
            credential,
            disclosures,
            anchor_id,
            anchor_payload_hash,
        }) => {
            let anchor_id = anchor_id.ok_or_else(|| {
                ChainSdkError::SigningFailed("did-sdk did not return the anchor id".into())
            })?;
            let payload_hash = anchor_payload_hash.ok_or_else(|| {
                ChainSdkError::SigningFailed(
                    "did-sdk did not return the anchor payload hash".into(),
                )
            })?;
            cleanup.disarm();
            Ok(SdIssuedCredential {
                credential,
                disclosures,
                anchor_id,
                payload_hash,
            })
        }
        Err(error) => {
            if let Some(anchor_id) = context.peek_anchor() {
                if let Err(cleanup_error) = sdk.revoke_anchor(&anchor_id).await {
                    tracing::warn!(
                        anchor_id = %anchor_id,
                        %cleanup_error,
                        "failed to revoke anchor after did-sdk issuance failure"
                    );
                } else {
                    // The guard would otherwise repeat the revocation on drop.
                    cleanup.disarm();
                }
            }
            if let Some(source_error) = context.take_error() {
                Err(source_error)
            } else {
                Err(error)
            }
        }
    }
}

fn fresh_sd_verification_nonce() -> Result<String, ChainSdkError> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|error| {
        ChainSdkError::ChainUnavailable(format!("SD verification nonce entropy: {error}"))
    })?;
    Ok(hex::encode(nonce))
}

fn verify_sd_anchor_with_roots(
    roots: &AnchorProofRoots,
    anchor_id: &str,
    nonce: &str,
    attested: &crate::AttestedAnchor,
    credential: &did_sdk::VerifiableCredential,
    now: u64,
) -> Result<AnchorRecord, ChainSdkError> {
    let evidence = AnchorEvidence {
        anchor_json: attested.anchor_json.clone(),
        proof: attested.proof.clone(),
    };
    let mut verifier = AnchorVerifier::new(roots.clone());
    verifier
        .register_claim_verifier(Box::new(IssuedVcClaimVerifier))
        .map_err(|error| {
            ChainSdkError::AttestationInvalid(format!("SD anchor verifier: {error}"))
        })?;
    let context = AnchorClaimContext::IssuedVc { vc: credential };
    verifier
        .verify(
            &evidence,
            &Expectation::new(anchor_id, nonce),
            &context,
            now,
        )
        .map(|verified| verified.record().clone())
        .map_err(|error| ChainSdkError::AttestationInvalid(format!("SD anchor evidence: {error}")))
}

/// Verify a participant through its signed attestation when roots are supplied.
async fn participant_for_sd_with_roots<C: ChainSdk + ?Sized>(
    sdk: &C,
    did: &str,
    roots: &AnchorProofRoots,
) -> Result<Option<ParticipantRecord>, ChainSdkError> {
    let nonce = fresh_sd_verification_nonce()?;
    let attested = sdk.get_participant_by_did_attested(did, &nonce).await?;
    let Some(attested) = attested else {
        return Ok(None);
    };
    if !roots.contains(&attested.proof.signer) {
        return Err(ChainSdkError::AttestationInvalid(
            "participant attestation signer is not a trusted Host root".into(),
        ));
    }
    crate::attestation::verify_attested_participant(
        &attested,
        None,
        Some(did),
        &nonce,
        &attested.proof.signer,
    )
    .map(Some)
}

/// Shared verification implementation.
pub(crate) async fn verify<C: ChainSdk + ?Sized>(
    sdk: &C,
    did: &dyn DidPort,
    presentation: &SdPresentation,
    expected: &SdExpected,
    anchor_proof_roots: Option<&AnchorProofRoots>,
) -> Result<SdVerificationReport, ChainSdkError> {
    if !sdk.capabilities().vc_wallet {
        return Err(ChainSdkError::Unsupported(
            "vc_wallet capability is disabled".into(),
        ));
    }
    if !sdk.capabilities().did_resolution {
        return Err(ChainSdkError::Unsupported(
            "did_resolution capability is disabled".into(),
        ));
    }
    if presentation.challenge != expected.challenge {
        return Err(ChainSdkError::Unauthorized(
            "challenge does not match this session".into(),
        ));
    }
    if presentation.domain != expected.domain {
        return Err(ChainSdkError::Unauthorized(
            "domain does not match this verifier".into(),
        ));
    }
    let Some(_disclosures) = presentation.disclosures.as_ref() else {
        return Err(ChainSdkError::DisclosureMissing(
            "VP has no disclosures (non-SD presentation)".into(),
        ));
    };
    if presentation.proof.is_none() {
        return Err(ChainSdkError::InvalidArgument(
            "VP has no holder proof".into(),
        ));
    }
    if presentation.verifiable_credential.is_empty() {
        return Err(ChainSdkError::InvalidArgument(
            "VP has no credential".into(),
        ));
    }
    if presentation.verifiable_credential.len() > MAX_SD_CREDENTIALS {
        return Err(ChainSdkError::InvalidArgument(format!(
            "SD presentation has more than {MAX_SD_CREDENTIALS} credentials"
        )));
    }

    // holder signature + challenge + VC signatures + disclosure hashes
    let outcome = did.verify_vp(presentation, &expected.challenge).await?;
    if !outcome.verified {
        return Err(ChainSdkError::VerificationFailed(
            outcome
                .reason
                .unwrap_or(did_sdk::VerificationReason::CredentialInvalid),
        ));
    }

    // The holder proof authenticates the presenter, not that the presenter owns
    // the credential subject. This SD profile binds a credential to its subject.
    for credential in &presentation.verifiable_credential {
        match credential
            .credential_subject
            .get("id")
            .and_then(Value::as_str)
        {
            Some(subject) if subject == presentation.holder => {}
            Some(subject) => {
                return Err(ChainSdkError::Unauthorized(format!(
                    "credential subject {subject} is not the presentation holder {}",
                    presentation.holder
                )));
            }
            None => {
                return Err(ChainSdkError::Unauthorized(
                    "credential subject must contain an id bound to the holder".into(),
                ));
            }
        }
    }

    let mut anchor_id = None;
    let mut undisclosed_count = 0usize;
    let mut credential_anchor_ids = Vec::with_capacity(presentation.verifiable_credential.len());
    let mut credential_disclosures = Vec::with_capacity(presentation.verifiable_credential.len());
    let mut disclosed = BTreeMap::new();
    let mut anchor_cache: HashMap<String, AnchorRecord> = HashMap::new();
    let mut participant_cache: HashMap<String, ParticipantRecord> = HashMap::new();
    let mut total_status_anchors = 0usize;
    for (index, credential) in presentation.verifiable_credential.iter().enumerate() {
        if let Some(status) = credential.credential_status.as_ref() {
            total_status_anchors = total_status_anchors
                .saturating_add(status_anchor_ids(status).map_or(0, |ids| ids.len()));
            if total_status_anchors > MAX_TOTAL_STATUS_ANCHORS {
                return Err(ChainSdkError::InvalidArgument(format!(
                    "SD presentation exceeds {MAX_TOTAL_STATUS_ANCHORS} credentialStatus anchors"
                )));
            }
        }
        let id = credential
            .anchor_id
            .clone()
            .ok_or_else(|| ChainSdkError::DisclosureMissing("VC has no anchor_id".into()))?;
        if anchor_id.is_none() {
            anchor_id = Some(id.clone());
        }
        credential_anchor_ids.push(id.clone());
        let anchor = if let Some(anchor) = anchor_cache.get(&id) {
            anchor.clone()
        } else {
            let anchor = if let Some(roots) = anchor_proof_roots {
                let nonce = fresh_sd_verification_nonce()?;
                let attested = sdk.get_anchor_attested_evidence(&id, &nonce).await?;
                verify_sd_anchor_with_roots(roots, &id, &nonce, &attested, credential, unix_now())?
            } else {
                sdk.get_anchor_for_verification(&id).await?
            };
            anchor_cache.insert(id.clone(), anchor.clone());
            anchor
        };
        verify_anchor_active(&anchor, unix_now())
            .map_err(crate::attestation::map_anchor_verification_error)?;
        verify_vc_anchor_binding(credential, &anchor)
            .map_err(crate::attestation::map_anchor_verification_error)?;
        let participant = if let Some(participant) = participant_cache.get(&credential.issuer) {
            participant.clone()
        } else {
            let participant = if let Some(roots) = anchor_proof_roots {
                participant_for_sd_with_roots(sdk, &credential.issuer, roots).await?
            } else {
                sdk.get_participant_by_did_for_verification(&credential.issuer)
                    .await?
            }
            .ok_or_else(|| ChainSdkError::ParticipantDidNotFound(credential.issuer.clone()))?;
            participant_cache.insert(credential.issuer.clone(), participant.clone());
            participant
        };
        if participant.controller_did != credential.issuer {
            return Err(ChainSdkError::InvalidArgument(format!(
                "participant {} controller {} does not match VC issuer {}",
                participant.participant_id, participant.controller_did, credential.issuer
            )));
        }
        if !participant.active {
            return Err(ChainSdkError::ParticipantInactive(
                participant.participant_id,
            ));
        }
        if !matches!(
            participant.chain_role,
            crate::types::ChainRole::Issuer | crate::types::ChainRole::ChainOwner
        ) {
            return Err(ChainSdkError::Unauthorized(format!(
                "issuer {} is not an authorized issuer participant",
                credential.issuer
            )));
        }
        if credential.credential_status.is_some() {
            let status = match anchor_proof_roots {
                Some(roots) => {
                    sdk.check_credential_status_with_roots(credential, roots)
                        .await?
                }
                None => sdk.check_credential_status(credential).await?,
            };
            match status {
                Some(CredentialStatus::Valid) => {}
                Some(CredentialStatus::Revoked) => {
                    return Err(ChainSdkError::InvalidArgument(
                        "credential status anchor is revoked".into(),
                    ));
                }
                Some(CredentialStatus::Unknown) => {
                    return Err(ChainSdkError::InvalidArgument(
                        "credential status is unknown".into(),
                    ));
                }
                None => {}
            }
        }
        let per_vc: BTreeMap<String, Value> = outcome
            .credential_disclosures
            .get(index)
            .into_iter()
            .flatten()
            .map(|disclosure| (disclosure.name.clone(), disclosure.value.clone()))
            .collect();
        for (name, value) in &per_vc {
            disclosed
                .entry(name.clone())
                .or_insert_with(|| value.clone());
        }
        let sd_count = credential
            .credential_subject
            .get("_sd")
            .and_then(Value::as_array)
            .map(|array| array.len())
            .unwrap_or(0);
        undisclosed_count += sd_count.saturating_sub(per_vc.len());
        credential_disclosures.push(per_vc);
    }

    Ok(SdVerificationReport {
        verified: true,
        anchor_id: anchor_id.unwrap_or_default(),
        disclosed,
        undisclosed_count,
        credential_anchor_ids,
        credential_disclosures,
    })
}

/// Resolve W3C `credentialStatus.anchorId` references through chain anchors.
pub(crate) async fn check_credential_status<C: ChainSdk + ?Sized>(
    sdk: &C,
    vc: &did_sdk::VerifiableCredential,
) -> Result<Option<CredentialStatus>, ChainSdkError> {
    check_credential_status_inner(sdk, vc, None).await
}

/// Resolve credential-status anchors with AnchorProof verification against `roots`.
pub(crate) async fn check_credential_status_with_roots<C: ChainSdk + ?Sized>(
    sdk: &C,
    vc: &did_sdk::VerifiableCredential,
    roots: &AnchorProofRoots,
) -> Result<Option<CredentialStatus>, ChainSdkError> {
    check_credential_status_inner(sdk, vc, Some(roots)).await
}

async fn check_credential_status_inner<C: ChainSdk + ?Sized>(
    sdk: &C,
    vc: &did_sdk::VerifiableCredential,
    roots: Option<&AnchorProofRoots>,
) -> Result<Option<CredentialStatus>, ChainSdkError> {
    let Some(status) = vc.credential_status.as_ref() else {
        return Ok(None);
    };
    let Some(anchor_ids) = status_anchor_ids(status) else {
        return Ok(Some(CredentialStatus::Unknown));
    };

    let mut all_valid = true;
    for anchor_id in anchor_ids {
        let anchor_result = if let Some(roots) = roots {
            let nonce = fresh_sd_verification_nonce()?;
            let attested = sdk.get_anchor_attested_evidence(&anchor_id, &nonce).await?;
            let evidence = AnchorEvidence {
                anchor_json: attested.anchor_json.clone(),
                proof: attested.proof.clone(),
            };
            AnchorProofV1Verifier
                .verify(&evidence, &Expectation::new(&anchor_id, &nonce), roots)
                .map_err(|error| {
                    ChainSdkError::AttestationInvalid(format!(
                        "credential-status anchor proof: {error}"
                    ))
                })?;
            serde_json::from_str::<AnchorRecord>(&attested.anchor_json).map_err(|error| {
                ChainSdkError::AttestationInvalid(format!("credential-status anchor: {error}"))
            })
        } else {
            sdk.get_anchor_for_verification(&anchor_id).await
        };
        match anchor_result {
            Ok(anchor) => {
                match verify_anchor_active(&anchor, unix_now()) {
                    Ok(()) => {}
                    Err(AnchorVerificationError::AnchorRevoked(_)) => {
                        return Ok(Some(CredentialStatus::Revoked));
                    }
                    Err(AnchorVerificationError::AnchorExpired(_)) => {
                        all_valid = false;
                        continue;
                    }
                    Err(error) => {
                        return Err(crate::attestation::map_anchor_verification_error(error));
                    }
                }
                if anchor.issuer_did != vc.issuer {
                    all_valid = false;
                }
            }
            Err(ChainSdkError::AnchorNotFound(_)) => {
                all_valid = false;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(Some(if all_valid {
        CredentialStatus::Valid
    } else {
        CredentialStatus::Unknown
    }))
}

fn status_anchor_ids(status: &Value) -> Option<Vec<String>> {
    let status_objects: Vec<&Value> = match status {
        Value::Array(items) if items.len() <= MAX_STATUS_ENTRIES => items.iter().collect(),
        Value::Object(_) => vec![status],
        _ => return None,
    };
    if status_objects.is_empty() {
        return None;
    }
    let mut anchor_ids = BTreeSet::new();
    for object in status_objects {
        let anchor_id = object
            .get("anchorId")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|anchor_id| !anchor_id.is_empty())?;
        anchor_ids.insert(anchor_id.to_string());
    }
    (!anchor_ids.is_empty()).then(|| anchor_ids.into_iter().collect())
}

#[async_trait]
impl SelectiveDisclosure for crate::mock::MockChainSdk {
    async fn issue_sd_credential(
        self: Arc<Self>,
        request: SdIssueRequest,
    ) -> Result<SdIssuedCredential, ChainSdkError> {
        let did = self
            .core()
            .did
            .clone()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("did-sdk not assembled".into()))?;
        issue(self, did, request).await
    }

    async fn verify_sd_presentation(
        &self,
        presentation: &SdPresentation,
        expected: &SdExpected,
    ) -> Result<SdVerificationReport, ChainSdkError> {
        let did = self
            .core()
            .did
            .as_deref()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("did-sdk not assembled".into()))?;
        verify(self, did, presentation, expected, None).await
    }

    async fn verify_sd_presentation_with_roots(
        &self,
        presentation: &SdPresentation,
        expected: &SdExpected,
        _anchor_proof_roots: &AnchorProofRoots,
    ) -> Result<SdVerificationReport, ChainSdkError> {
        // MockChainSdk is the explicitly trusted in-process backend.
        self.verify_sd_presentation(presentation, expected).await
    }
}

#[async_trait]
impl SelectiveDisclosure for crate::centralized::CentralizedChainSdk {
    async fn issue_sd_credential(
        self: Arc<Self>,
        request: SdIssueRequest,
    ) -> Result<SdIssuedCredential, ChainSdkError> {
        let did = self
            .core()
            .did
            .clone()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("did-sdk not assembled".into()))?;
        issue(self, did, request).await
    }

    async fn verify_sd_presentation(
        &self,
        _presentation: &SdPresentation,
        _expected: &SdExpected,
    ) -> Result<SdVerificationReport, ChainSdkError> {
        Err(ChainSdkError::ConfigError(
            "SD verification requires AnchorProofRoots; use verify_sd_presentation_with_roots"
                .into(),
        ))
    }

    async fn verify_sd_presentation_with_roots(
        &self,
        presentation: &SdPresentation,
        expected: &SdExpected,
        anchor_proof_roots: &AnchorProofRoots,
    ) -> Result<SdVerificationReport, ChainSdkError> {
        let did = self
            .core()
            .did
            .as_deref()
            .ok_or_else(|| ChainSdkError::SignerUnavailable("did-sdk not assembled".into()))?;
        verify(self, did, presentation, expected, Some(anchor_proof_roots)).await
    }
}

#[cfg(test)]
mod root_aware_verification_tests {
    #![allow(clippy::expect_used, clippy::unwrap_used)]
    use super::*;
    use did_sdk::keyvault_core::crypto::ed25519::sign_with_seed;
    use did_sdk::keyvault_core::crypto::encode_did_key;

    fn root(seed: [u8; 32]) -> String {
        let signing = did_sdk::keyvault_core::crypto::ed25519_dalek::SigningKey::from_bytes(&seed);
        encode_did_key(&signing.verifying_key().to_bytes())
    }

    fn vc() -> did_sdk::VerifiableCredential {
        did_sdk::VerifiableCredential {
            context: vec!["https://www.w3.org/ns/credentials/v2".into()],
            id: "urn:uuid:root-aware-sd".into(),
            types: vec!["VerifiableCredential".into(), "SdTest".into()],
            issuer: "did:key:z6MkTestIssuer".into(),
            issuance_date: "2026-01-01T00:00:00Z".into(),
            expiration_date: None,
            credential_subject: serde_json::json!({"id": "did:key:z6MkTestHolder"}),
            credential_status: None,
            proof: None,
            anchor_id: None,
            host_proof: None,
        }
    }

    fn attested(
        credential: &did_sdk::VerifiableCredential,
        seed: [u8; 32],
        nonce: &str,
    ) -> crate::AttestedAnchor {
        let record = crate::AnchorRecord {
            anchor_id: "anchor:sd-root-test".into(),
            anchor_type: AnchorType::IssuedVc,
            submitter_id: 1,
            issuer_did: credential.issuer.clone(),
            delegated_by_did: None,
            payload_hash: did_sdk::anchor_payload_hash(credential).unwrap(),
            revoked: false,
            created_at: 1,
            valid_until: 0,
            subject: None,
            public_payload: None,
            service_id: None,
            profile: None,
            issuer_host: None,
            issuer_host_proof: None,
            subject_host: None,
        };
        let anchor_json = serde_json::to_string(&record).unwrap();
        let attested_at = unix_now();
        let input = format!("AnchorProof-v1\n{nonce}\n{attested_at}\n{anchor_json}");
        crate::AttestedAnchor {
            anchor_json,
            proof: did_sdk::AnchorProof {
                version: 1,
                nonce: nonce.into(),
                attested_at,
                signer: root(seed),
                signature: hex::encode(sign_with_seed(&seed, input.as_bytes())),
            },
        }
    }

    #[test]
    fn sd_anchor_requires_trusted_root_and_valid_claim_binding() {
        let mut credential = vc();
        credential.anchor_id = Some("anchor:sd-root-test".into());
        let seed = [0x55; 32];
        let nonce = "root-aware-nonce";
        let evidence = attested(&credential, seed, nonce);
        let now = unix_now();
        let roots = AnchorProofRoots::from_dids([root(seed)]).unwrap();
        verify_sd_anchor_with_roots(
            &roots,
            "anchor:sd-root-test",
            nonce,
            &evidence,
            &credential,
            now,
        )
        .expect("trusted root verifies the IssuedVc anchor");
        let wrong = AnchorProofRoots::from_dids([root([0x66; 32])]).unwrap();
        assert!(
            verify_sd_anchor_with_roots(
                &wrong,
                "anchor:sd-root-test",
                nonce,
                &evidence,
                &credential,
                now,
            )
            .is_err()
        );
    }
}
