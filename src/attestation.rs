//! G8 attestation verification for consuming SDKs.

use did_sdk::keyvault_core::crypto::{decode_did_key_pubkey, ed25519};

use crate::{AnchorRecord, AttestedAnchor, ChainSdkError};

/// Verify a chain-owner attestation against a pinned signer and the caller's request context.
///
/// Checks version, nonce binding, signer pin, anchor id, exact `anchor_json`, and the
/// `AnchorAttestation-v1` Ed25519 signature. Returns the parsed anchor record.
pub fn verify_attested_anchor(
    attested: &AttestedAnchor,
    expected_anchor_id: &str,
    expected_nonce: &str,
    trust_root: &str,
) -> Result<AnchorRecord, ChainSdkError> {
    if attested.proof.version != 1 {
        return Err(ChainSdkError::AttestationInvalid(format!(
            "unsupported proof version {}",
            attested.proof.version
        )));
    }
    if attested.proof.nonce != expected_nonce {
        return Err(ChainSdkError::AttestationInvalid(
            "nonce does not match the request".into(),
        ));
    }
    if attested.proof.signer != trust_root {
        return Err(ChainSdkError::AttestationInvalid(format!(
            "signer {} does not match pinned trust root {trust_root}",
            attested.proof.signer
        )));
    }
    let record: AnchorRecord = serde_json::from_str(&attested.anchor_json)
        .map_err(|error| ChainSdkError::AttestationInvalid(format!("anchor_json: {error}")))?;
    if record.anchor_id != expected_anchor_id {
        return Err(ChainSdkError::AttestationInvalid(format!(
            "anchor id {} does not match request {expected_anchor_id}",
            record.anchor_id
        )));
    }
    let public = decode_did_key_pubkey(trust_root)
        .map_err(|error| ChainSdkError::AttestationInvalid(format!("trust root: {error}")))?;
    let signature = hex::decode(&attested.proof.signature)
        .map_err(|error| ChainSdkError::AttestationInvalid(format!("signature hex: {error}")))?;
    let input = format!(
        "AnchorAttestation-v1\n{}\n{}\n{}",
        attested.proof.nonce, attested.proof.attested_at, attested.anchor_json
    );
    if !ed25519::verify(&public, input.as_bytes(), &signature) {
        return Err(ChainSdkError::AttestationInvalid(
            "attestation signature verification failed".into(),
        ));
    }
    Ok(record)
}
