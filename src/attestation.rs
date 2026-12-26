//! chain-owner attestation verification for consuming SDKs.

use std::time::{SystemTime, UNIX_EPOCH};

use did_sdk::anchor::AnchorVerificationError;
use did_sdk::keyvault_core::crypto::{decode_did_key_pubkey, ed25519};

use crate::service_identity::ServiceIdentity;
use crate::{
    AttestedParticipant, AttestedService, AttestedServiceHostBinding, ChainSdkError,
    ParticipantRecord, ServiceHostBindingEvidence,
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
    verify_record_proof(
        "ServiceAttestation-v1",
        &attested.service_json,
        &attested.proof,
        expected_nonce,
        trust_root,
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

/// Verify nonce-bound chain-owner Service HostBinding evidence and compare it to the caller's
/// requested ServiceID and HostRef (HostID + HostKeyBinding hash).
pub fn verify_attested_service_host_binding(
    attested: &AttestedServiceHostBinding,
    expected_service_id: &str,
    expected_host: &crate::HostRef,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<ServiceHostBindingEvidence, ChainSdkError> {
    verify_record_proof(
        "ServiceHostBindingAttestation-v1",
        &attested.binding_json,
        &attested.proof,
        expected_nonce,
        trust_root,
    )?;
    let binding: ServiceHostBindingEvidence = serde_json::from_str(&attested.binding_json)
        .map_err(|error| {
            ChainSdkError::AttestationInvalid(format!("service host binding_json: {error}"))
        })?;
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
    Ok(binding)
}

pub(crate) fn verify_record_proof(
    domain: &str,
    record_json: &str,
    proof: &crate::AnchorProof,
    expected_nonce: &str,
    trust_root: &str,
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
    let now = now_unix();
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
