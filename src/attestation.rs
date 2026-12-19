//! G8 attestation verification for consuming SDKs.

use crate::{AnchorRecord, AttestedAnchor, ChainSdkError};
use did_sdk::anchor::AnchorVerificationError;

/// Verify a chain-owner attestation against a pinned signer and the caller's request context.
///
/// This is a thin adapter over the shared did-sdk verification implementation. Checks version,
/// nonce binding, signer pin, anchor id, exact `anchor_json`, and the `AnchorAttestation-v1`
/// Ed25519 signature. Returns the parsed anchor record.
pub fn verify_attested_anchor(
    attested: &AttestedAnchor,
    expected_anchor_id: &str,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<AnchorRecord, ChainSdkError> {
    did_sdk::anchor::verify_attested_anchor(
        attested,
        expected_anchor_id,
        expected_nonce,
        trust_root,
    )
    .map_err(|error| ChainSdkError::AttestationInvalid(error.to_string()))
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
        E::UnsupportedVersion(_)
        | E::NonceMismatch
        | E::SignerMismatch { .. }
        | E::UntrustedSigner { .. }
        | E::InvalidProof(_)
        | E::InvalidAnchorJson(_)
        | E::InvalidTrustAnchor(_)
        | E::NoTrustedSigner(_) => ChainSdkError::AttestationInvalid(error.to_string()),
    }
}
