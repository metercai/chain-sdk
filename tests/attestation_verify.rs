//! G8: verify chain-owner attestations against a pinned signer.

#![allow(clippy::unwrap_used, clippy::expect_used)]
use chain_sdk::keyvault_core::crypto::{
    ed25519::sign_with_seed, ed25519_dalek::SigningKey, encode_did_key,
};
use chain_sdk::{
    AnchorProof, AnchorRecord, AnchorType, AttestedAnchor, ChainSdkError, verify_attested_anchor,
};

fn fixture() -> (AttestedAnchor, &'static str) {
    let seed: [u8; 32] = [0x33; 32];
    let signing_key = SigningKey::from_bytes(&seed);
    let signer = encode_did_key(&signing_key.verifying_key().to_bytes());
    let record = AnchorRecord {
        anchor_id: "anchor:1".into(),
        anchor_type: AnchorType::EmailBinding,
        submitter_id: 1,
        issuer_did: "did:web:issuer.example".into(),
        delegated_by_did: None,
        payload_hash: "blake2b:aa".into(),
        revoked: false,
        created_at: 1,
        valid_until: 2,
        subject: None,
        public_payload: None,
        service_id: None,
        profile: None,
        issuer_host: None,
        issuer_host_proof: None,
        subject_host: None,
    };
    let anchor_json = serde_json::to_string(&record).unwrap();
    let nonce = "bm9uY2U";
    let attested_at = 1_700_000_000u64;
    let input = format!("AnchorAttestation-v1\n{nonce}\n{attested_at}\n{anchor_json}");
    let signature = hex::encode(sign_with_seed(&seed, input.as_bytes()));
    let attested = AttestedAnchor {
        anchor_json,
        proof: AnchorProof {
            version: 1,
            nonce: nonce.into(),
            attested_at,
            signer,
            signature,
        },
    };
    (attested, nonce)
}

#[test]
fn verifies_valid_attestation() {
    let (attested, nonce) = fixture();
    let record =
        verify_attested_anchor(&attested, "anchor:1", nonce, &attested.proof.signer).unwrap();
    assert_eq!(record.anchor_id, "anchor:1");
}

#[test]
fn rejects_nonce_signer_and_anchor_mismatch() {
    let (attested, nonce) = fixture();
    assert!(matches!(
        verify_attested_anchor(&attested, "anchor:1", "other", &attested.proof.signer),
        Err(ChainSdkError::AttestationInvalid(_))
    ));
    assert!(matches!(
        verify_attested_anchor(&attested, "anchor:2", nonce, &attested.proof.signer),
        Err(ChainSdkError::AttestationInvalid(_))
    ));
    assert!(matches!(
        verify_attested_anchor(&attested, "anchor:1", nonce, "did:key:z6MkNotTheSigner"),
        Err(ChainSdkError::AttestationInvalid(_))
    ));
}

#[test]
fn rejects_tampered_anchor_json() {
    let (mut attested, nonce) = fixture();
    attested.anchor_json = attested.anchor_json.replace("blake2b:aa", "blake2b:bb");
    assert!(matches!(
        verify_attested_anchor(&attested, "anchor:1", nonce, &attested.proof.signer),
        Err(ChainSdkError::AttestationInvalid(_))
    ));
}
