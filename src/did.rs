//! Public DID primitives.
//!
//! `did-sdk`/`keyvault-core` remains the implementation; this module makes the two operations a
//! gateway/host actually needs public, so callers do not decode `did:key` or verify Ed25519
//! themselves.

use crate::error::ChainSdkError;
use crate::types::Ed25519PublicKey;

/// Decode a `did:key:z…` Ed25519 public key.
pub fn resolve_did_key(did: &str) -> Result<Ed25519PublicKey, ChainSdkError> {
    did_sdk::keyvault_core::crypto::decode_did_key_pubkey(did)
        .map(Ed25519PublicKey)
        .map_err(|error| ChainSdkError::InvalidArgument(format!("did:key: {error}")))
}

/// Verify an Ed25519 signature over `message`.
#[must_use]
pub fn verify_ed25519(public: &Ed25519PublicKey, message: &[u8], signature: &[u8]) -> bool {
    did_sdk::keyvault_core::crypto::ed25519::verify(public.as_bytes(), message, signature)
}

/// Resolve the DID and verify in one call.
#[must_use]
pub fn verify_did_key_signature(did: &str, message: &[u8], signature: &[u8]) -> bool {
    resolve_did_key(did)
        .map(|public| verify_ed25519(&public, message, signature))
        .unwrap_or(false)
}
