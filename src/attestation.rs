//! chain-owner attestation verification for consuming SDKs.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use did_sdk::anchor::AnchorVerificationError;
use did_sdk::keyvault_core::crypto::{decode_did_key_pubkey, ed25519};

use crate::service_identity::ServiceIdentity;
use crate::{
    AttestedParticipant, AttestedPersonProvider, AttestedPersonProviderList, AttestedService,
    AttestedServiceHostBinding, ChainSdkError, ParticipantRecord, PersonProviderRecord,
    ServiceHostBindingEvidence,
};

/// Maximum accepted clock difference for participant/service attestation
/// timestamps. The nonce remains the primary replay protection; this bounds
/// stale/future signed evidence.
pub const ATTESTATION_MAX_CLOCK_SKEW_SECS: u64 = 300;

/// Verify a participant attestation against the pinned signer and request context.
///
/// Checks proof version, nonce, signer/trust-root pin, freshness, the exact
/// `ParticipantAttestation-v1` Ed25519 signature, the exact JSON string, and the
/// requested participant id/controller DID. Returns the parsed record only after
/// all checks pass.
pub fn verify_attested_participant(
    attested: &AttestedParticipant,
    expected_participant_id: Option<u32>,
    expected_controller_did: Option<&str>,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<ParticipantRecord, ChainSdkError> {
    if expected_participant_id.is_none() && expected_controller_did.is_none() {
        return Err(ChainSdkError::InvalidArgument(
            "participant attestation verification requires an expected id or DID".into(),
        ));
    }
    verify_record_proof(
        "ParticipantAttestation-v1",
        &attested.participant_json,
        &attested.proof,
        expected_nonce,
        trust_root,
    )?;
    let record: ParticipantRecord = serde_json::from_str(&attested.participant_json)
        .map_err(|error| ChainSdkError::AttestationInvalid(format!("participant_json: {error}")))?;
    if let Some(expected) = expected_participant_id
        && record.participant_id != expected
    {
        return Err(ChainSdkError::AttestationInvalid(format!(
            "participant attestation id {} does not match requested {expected}",
            record.participant_id
        )));
    }
    if let Some(expected) = expected_controller_did
        && record.controller_did != expected
    {
        return Err(ChainSdkError::AttestationInvalid(format!(
            "participant attestation controller {} does not match requested {expected}",
            record.controller_did
        )));
    }
    Ok(record)
}

/// Verify a service-identity attestation against the pinned signer and request context.
///
/// Checks proof version, nonce, signer/trust-root pin, freshness, the exact
/// `ServiceAttestation-v1` Ed25519 signature, the exact JSON string, and the
/// requested service id. Returns the parsed service identity only after all
/// checks pass.
pub fn verify_attested_service(
    attested: &AttestedService,
    expected_service_id: &str,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<ServiceIdentity, ChainSdkError> {
    verify_attested_service_at(
        attested,
        expected_service_id,
        expected_nonce,
        trust_root,
        now_unix(),
    )
}

/// Verify a service-identity attestation at an explicit trusted clock.
///
/// This is [`verify_attested_service`] with the freshness window evaluated against
/// `now` (Unix seconds) instead of the process wall clock. It returns the complete
/// signed [`ServiceIdentity`], including every role binding, without applying any
/// active/scope policy.
pub fn verify_attested_service_at(
    attested: &AttestedService,
    expected_service_id: &str,
    expected_nonce: &str,
    trust_root: &str,
    now: u64,
) -> Result<ServiceIdentity, ChainSdkError> {
    verify_record_proof_at(
        "ServiceAttestation-v1",
        &attested.service_json,
        &attested.proof,
        expected_nonce,
        trust_root,
        now,
    )?;
    let identity: ServiceIdentity = serde_json::from_str(&attested.service_json)
        .map_err(|error| ChainSdkError::AttestationInvalid(format!("service_json: {error}")))?;
    if identity.service_id != expected_service_id {
        return Err(ChainSdkError::AttestationInvalid(format!(
            "service attestation id {} does not match requested {expected_service_id}",
            identity.service_id
        )));
    }
    Ok(identity)
}

/// Verify a Person Provider Registry record attestation and return the record.
///
/// Checks the `PersonProviderAttestation-v1` proof (version, nonce, signer,
/// freshness and the Ed25519 signature over the exact `provider_json`), parses
/// the record, and, when supplied, checks `record.provider_id` against
/// `expected_provider_id`. The registry record is Provider discovery metadata
/// only and never encodes Service trust policy.
pub fn verify_attested_person_provider(
    attested: &AttestedPersonProvider,
    expected_provider_id: Option<&str>,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<PersonProviderRecord, ChainSdkError> {
    verify_attested_person_provider_at(
        attested,
        expected_provider_id,
        expected_nonce,
        trust_root,
        now_unix(),
    )
}

/// Verify a Person Provider Registry record attestation at an explicit trusted clock.
///
/// This is [`verify_attested_person_provider`] with the freshness window evaluated
/// against `now` (Unix seconds) instead of the process wall clock. The caller must
/// supply a trusted time; the proof freshness check uses the same symmetric
/// [`ATTESTATION_MAX_CLOCK_SKEW_SECS`] window.
pub fn verify_attested_person_provider_at(
    attested: &AttestedPersonProvider,
    expected_provider_id: Option<&str>,
    expected_nonce: &str,
    trust_root: &str,
    now: u64,
) -> Result<PersonProviderRecord, ChainSdkError> {
    verify_record_proof_at(
        "PersonProviderAttestation-v1",
        &attested.provider_json,
        &attested.proof,
        expected_nonce,
        trust_root,
        now,
    )?;
    let record: PersonProviderRecord = serde_json::from_str(&attested.provider_json)
        .map_err(|error| ChainSdkError::AttestationInvalid(format!("provider_json: {error}")))?;
    if let Some(expected) = expected_provider_id
        && record.provider_id != expected
    {
        return Err(ChainSdkError::AttestationInvalid(format!(
            "person provider attestation id {} does not match requested {expected}",
            record.provider_id
        )));
    }
    Ok(record)
}

/// Verify the active Person Provider list attestation and return its records.
///
/// Checks the `PersonProviderListAttestation-v1` proof (version, nonce, signer,
/// freshness and the Ed25519 signature over the exact `providers_json`) and
/// parses the JSON array. Availability and Service trust policy are not inferred:
/// callers use [`PersonProviderRecord::is_active_at`] and their own
/// `accepted_provider_ids` / `minimum_assurance` policy.
pub fn verify_attested_person_provider_list(
    attested: &AttestedPersonProviderList,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<Vec<PersonProviderRecord>, ChainSdkError> {
    verify_record_proof(
        "PersonProviderListAttestation-v1",
        &attested.providers_json,
        &attested.proof,
        expected_nonce,
        trust_root,
    )?;
    serde_json::from_str(&attested.providers_json)
        .map_err(|error| ChainSdkError::AttestationInvalid(format!("providers_json: {error}")))
}

/// Verify nonce-bound chain-owner Service HostBinding evidence and compare it to the caller's
/// requested ServiceID and HostRef (HostID + HostKeyBinding hash).
pub fn verify_attested_service_host_binding(
    attested: &AttestedServiceHostBinding,
    expected_service_id: &str,
    expected_host: &crate::HostRef,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<ServiceHostBindingEvidence, ChainSdkError> {
    verify_attested_service_host_binding_at(
        attested,
        expected_service_id,
        expected_host,
        expected_nonce,
        trust_root,
        now_unix(),
    )
}

/// Verify Service HostBinding evidence at an explicit trusted clock.
///
/// This is [`verify_attested_service_host_binding`] with the freshness window
/// evaluated against `now` instead of the process wall clock. It binds the exact
/// ServiceID, HostID and HostKeyBinding hash.
pub fn verify_attested_service_host_binding_at(
    attested: &AttestedServiceHostBinding,
    expected_service_id: &str,
    expected_host: &crate::HostRef,
    expected_nonce: &str,
    trust_root: &str,
    now: u64,
) -> Result<ServiceHostBindingEvidence, ChainSdkError> {
    let binding =
        parse_attested_service_host_binding_at(attested, expected_nonce, trust_root, now)?;
    if binding.service_id != expected_service_id
        || binding.host_id != expected_host.host_id
        || binding.host_key_binding_hash != expected_host.host_key_binding_hash
    {
        return Err(ChainSdkError::AttestationInvalid(
            "service host binding evidence does not match the requested service/HostRef".into(),
        ));
    }
    if binding.binding_hash.trim().is_empty() {
        return Err(ChainSdkError::AttestationInvalid(
            "service host binding evidence has an empty binding hash".into(),
        ));
    }
    if binding.host_key_binding_hash.trim().is_empty() {
        return Err(ChainSdkError::AttestationInvalid(
            "service host binding evidence has an empty HostKeyBinding hash".into(),
        ));
    }
    Ok(binding)
}

/// Verify Service HostBinding evidence against exact ServiceID and HostID at `now`.
///
/// The chain-owner route addressed by ServiceID and HostID does not carry an expected
/// HostKeyBinding hash. Callers that have a full [`crate::HostRef`] should use
/// [`verify_attested_service_host_binding_at`] to bind that hash too. This function still
/// verifies the proof signer/trust root, domain, nonce, freshness, exact ServiceID and
/// HostID, and that the signed evidence has non-empty binding and HostKeyBinding hashes.
pub fn verify_attested_service_host_binding_ids_at(
    attested: &AttestedServiceHostBinding,
    expected_service_id: &str,
    expected_host_id: &str,
    expected_nonce: &str,
    trust_root: &str,
    now: u64,
) -> Result<ServiceHostBindingEvidence, ChainSdkError> {
    let binding =
        parse_attested_service_host_binding_at(attested, expected_nonce, trust_root, now)?;
    if binding.service_id != expected_service_id || binding.host_id != expected_host_id {
        return Err(ChainSdkError::AttestationInvalid(
            "service host binding evidence does not match the requested service/host".into(),
        ));
    }
    if binding.binding_hash.trim().is_empty() {
        return Err(ChainSdkError::AttestationInvalid(
            "service host binding evidence has an empty binding hash".into(),
        ));
    }
    if binding.host_key_binding_hash.trim().is_empty() {
        return Err(ChainSdkError::AttestationInvalid(
            "service host binding evidence has an empty HostKeyBinding hash".into(),
        ));
    }
    Ok(binding)
}

fn parse_attested_service_host_binding_at(
    attested: &AttestedServiceHostBinding,
    expected_nonce: &str,
    trust_root: &str,
    now: u64,
) -> Result<ServiceHostBindingEvidence, ChainSdkError> {
    verify_record_proof_at(
        "ServiceHostBindingAttestation-v1",
        &attested.binding_json,
        &attested.proof,
        expected_nonce,
        trust_root,
        now,
    )?;
    let binding: ServiceHostBindingEvidence = serde_json::from_str(&attested.binding_json)
        .map_err(|error| {
            ChainSdkError::AttestationInvalid(format!("service host binding_json: {error}"))
        })?;
    Ok(binding)
}

pub(crate) fn verify_record_proof(
    domain: &str,
    record_json: &str,
    proof: &crate::AnchorProof,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<(), ChainSdkError> {
    verify_record_proof_at(
        domain,
        record_json,
        proof,
        expected_nonce,
        trust_root,
        now_unix(),
    )
}

pub(crate) fn verify_record_proof_at(
    domain: &str,
    record_json: &str,
    proof: &crate::AnchorProof,
    expected_nonce: &str,
    trust_root: &str,
    now: u64,
) -> Result<(), ChainSdkError> {
    if proof.version != 1 {
        return Err(ChainSdkError::AttestationInvalid(format!(
            "unsupported attestation proof version {}",
            proof.version
        )));
    }
    if proof.nonce != expected_nonce {
        return Err(ChainSdkError::AttestationInvalid(
            "attestation nonce mismatch".into(),
        ));
    }
    if proof.signer != trust_root {
        return Err(ChainSdkError::AttestationInvalid(
            "attestation signer does not match the pinned trust root".into(),
        ));
    }
    if proof.attested_at > now.saturating_add(ATTESTATION_MAX_CLOCK_SKEW_SECS)
        || now
            > proof
                .attested_at
                .saturating_add(ATTESTATION_MAX_CLOCK_SKEW_SECS)
    {
        return Err(ChainSdkError::AttestationInvalid(
            "attestation timestamp is outside the accepted freshness window".into(),
        ));
    }
    let public = decode_did_key_pubkey(trust_root)
        .map_err(|error| ChainSdkError::AttestationInvalid(format!("trust root: {error}")))?;
    let signature = hex::decode(&proof.signature).map_err(|error| {
        ChainSdkError::AttestationInvalid(format!("attestation signature hex: {error}"))
    })?;
    let input = format!(
        "{domain}\n{}\n{}\n{record_json}",
        proof.nonce, proof.attested_at
    );
    if !ed25519::verify(&public, input.as_bytes(), &signature) {
        return Err(ChainSdkError::AttestationInvalid(
            "attestation signature verification failed".into(),
        ));
    }
    Ok(())
}

fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or_default()
}

/// Generate a fresh URL-safe attestation nonce (32 random bytes, base64url).
pub(crate) fn fresh_attestation_nonce() -> Result<String, ChainSdkError> {
    let mut nonce_bytes = [0u8; 32];
    getrandom::fill(&mut nonce_bytes).map_err(|error| {
        ChainSdkError::ChainUnavailable(format!("verification nonce entropy: {error}"))
    })?;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(nonce_bytes))
}

/// Generate a fresh 64-character lowercase-hex attestation read nonce.
pub(crate) fn fresh_hex_attestation_nonce() -> Result<String, ChainSdkError> {
    let mut nonce_bytes = [0u8; 32];
    getrandom::fill(&mut nonce_bytes).map_err(|error| {
        ChainSdkError::ChainUnavailable(format!("verification nonce entropy: {error}"))
    })?;
    Ok(hex::encode(nonce_bytes))
}

pub(crate) fn map_anchor_verification_error(error: AnchorVerificationError) -> ChainSdkError {
    use AnchorVerificationError as E;
    match error {
        E::AnchorRevoked(anchor_id) => ChainSdkError::AnchorRevoked(anchor_id),
        E::AnchorExpired(anchor_id) => ChainSdkError::AnchorExpired(anchor_id),
        E::PayloadHashMismatch { expected, actual } => ChainSdkError::AnchorPayloadMismatch(
            format!("expected {expected}, recomputed {actual}"),
        ),
        E::AnchorTypeMismatch { actual } => ChainSdkError::InvalidArgument(format!(
            "credential anchor has non-IssuedVc type {actual:?}"
        )),
        E::IssuerMismatch { expected, actual } => ChainSdkError::InvalidArgument(format!(
            "credential anchor issuer {actual} does not match VC issuer {expected}"
        )),
        E::AnchorIdMismatch { expected, actual } => ChainSdkError::InvalidArgument(format!(
            "credential anchor id {actual} does not match expected {expected}"
        )),
        E::CredentialAnchorMissing => {
            ChainSdkError::DisclosureMissing("VC has no anchor_id".into())
        }
        E::InvalidCredential(message) => ChainSdkError::InvalidArgument(message),
    }
}
